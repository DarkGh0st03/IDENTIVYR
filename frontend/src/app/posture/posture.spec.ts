/* The posture page (UIR-001) through the real router, interceptor and HTTP testing backend, and what it counts. */
import { TestBed } from '@angular/core/testing';
import { BINDING, BLIND, CLEAR, EVALUATION, LATEST, LEAVER, MEMBER, NEVER, NEVER_EVALUATED, NO_OWNER, page } from '../../testing/governance-documents';
import * as LAB from '../../testing/governance-lab-documents';
import { LAB_SOURCES } from '../../testing/lab-documents';
import { all, carriesOverride, open, overridden, q, rows, settle } from '../../testing/page-harness';
import * as RECORDED from '../../testing/posture-lab-documents';
import { LIST } from '../../testing/remediation-documents';
import { LAB_LIST_CLOSED } from '../../testing/remediation-lab-documents';
import { FINDINGS_URL, LATEST_EVALUATION_URL } from '../governance/governance-api';
import { EvaluationDocument, EvaluationSummary, Finding, FindingPage } from '../governance/governance.models';
import { PROJECTION_SOURCES_URL } from '../identity/identity-api';
import { REMEDIATIONS_URL } from '../remediation/remediation-api';
import { RemediationList } from '../remediation/remediation.models';
import { MOST_CORRECTIONS, MOST_FINDINGS, between, byStanding, coverageOf, sinceEvaluation, spanText, tally, together, usable, unknownRules } from './posture';

type Failure = { status: number };
interface Answers {
  findings: unknown;
  evaluation: unknown;
  sources: unknown;
  corrections: unknown;
}
const failed = (status: number): Failure => ({ status });
const isFailure = (a: unknown): a is Failure => typeof a === 'object' && a !== null && Object.keys(a).join() === 'status';

const text = (el: Element, id: string) => (el.querySelector(`[data-testid="${id}"]`)?.textContent ?? '').replace(/\s+/g, ' ').trim();
const plain = (e: Element | null) => (e?.textContent ?? '').replace(/\s+/g, ' ').trim();
const part = (el: HTMLElement, name: string) => q(el, `part-${name}`) as HTMLElement;
const row = (el: HTMLElement, rule: string) => el.querySelector(`[data-testid="by-rule"] tr[data-rule="${rule}"]`) as HTMLElement;
const cells = (r: Element) => all(r as HTMLElement, 'td').map(plain);
const sight = (el: HTMLElement, rule: string) => text(row(el, rule), 'sight');
const href = (e: Element | null) => e?.getAttribute('href');

/** Four open findings of evaluation 5, and what that evaluation could not see. */
const FOUND = [LEAVER, BINDING, NO_OWNER, BLIND];
const counts = (more: Partial<EvaluationSummary> = {}): EvaluationSummary => ({ ...EVALUATION, controls: 2, controlsNotEvaluable: 1, objectsNotEvaluable: 21, openFindings: 4, ...more });
const evaluated = (more: Partial<EvaluationSummary> = {}): EvaluationDocument => ({ ...LATEST, evaluation: { ...LATEST.evaluation!, ...counts(more) } });
const USUAL: Answers = { findings: page(FOUND, counts()), evaluation: evaluated(), sources: LAB_SOURCES, corrections: LIST };

const URLS: Record<keyof Answers, string> = {
  findings: FINDINGS_URL, evaluation: LATEST_EVALUATION_URL, sources: PROJECTION_SOURCES_URL, corrections: REMEDIATIONS_URL,
};
const RULES = ['G01', 'G02', 'G03', 'G04', 'G05', 'G06', 'G07', 'G08', 'G09', 'G10'];
/** The core filters by rule: a page of findings stands for one answer for each rule. A function gives each rule its own. */
type ByRule = (rule: string) => unknown;
const ofRule = (answer: unknown, rule: string): unknown =>
  typeof answer === 'function' ? (answer as ByRule)(rule) : isFailure(answer) ? answer : { ...(answer as FindingPage), findings: (answer as FindingPage).findings.filter((f) => f.rule === rule) };
const except = (rule: string, answer: unknown): ByRule => (r) => (r === rule ? answer : ofRule(USUAL.findings, r));
type Opened = Awaited<ReturnType<typeof open>>;
function flush(request: ReturnType<Opened['http']['expectOne']>, answer: unknown) {
  if (isFailure(answer)) {
    request.flush(null, { status: answer.status, statusText: 'Failed' });
  } else {
    request.flush(answer as object);
  }
  return request.request;
}
function reply(http: Opened['http'], part: keyof Answers, answer: unknown, rules = RULES) {
  return part === 'findings'
    ? rules.map((rule) => flush(http.expectOne((r) => r.url === FINDINGS_URL && r.params.get('rule') === rule), ofRule(answer, rule)))
    : [flush(http.expectOne((r) => r.url === URLS[part]), answer)];
}
async function posture(answers: Partial<Answers> = {}) {
  const p = await open('/posture');
  const given = { ...USUAL, ...answers };
  const requests = (Object.keys(URLS) as (keyof Answers)[]).flatMap((part) => reply(p.http, part, given[part]));
  return { ...p, requests, el: await settle(p.harness) };
}

describe('Posture', () => {
  it('asks for the open findings of each rule, the latest evaluation, the sources and the corrections, and nothing else', async () => {
    const { requests, http } = await posture();
    http.verify();
    expect(requests.every((r) => r.method === 'GET')).toBe(true);
    expect(requests.length).toBe(13);
    requests.slice(0, 10).forEach((request, i) => {
      expect(request.params.keys().sort()).toEqual(['limit', 'rule', 'state']);
      expect(request.params.get('rule')).toBe(RULES[i]);
      expect(request.params.get('state')).toBe('open');
      expect(request.params.get('limit')).toBe(`${MOST_FINDINGS}`);
    });
  });

  it('counts the findings of each rule, and links each number to the list with the same filters', async () => {
    const { el } = await posture({ findings: page([LEAVER, { ...BINDING, id: 'x' }, BINDING, { ...BINDING, id: 'y', severity: 'LOW' }, NO_OWNER, BLIND], counts({ openFindings: 6 })), evaluation: evaluated({ openFindings: 6 }) });
    expect(all(el, '[data-testid="by-rule"] tbody tr').map((r) => cells(r).slice(0, 2))).toEqual([['1', '1'], ['1', '0'], ['3', '2'], ['0', '0'], ['1', '0'], ['0', '0'], ['0', '0'], ['0', '0'], ['0', '0'], ['0', '0']]);
    expect(text(el, 'total')).toBe('6 open in all, blind controls and findings with an exception included.');
    expect(href(q(el, 'total')!.querySelector('a'))).toBe('/findings');
    for (const rule of RULES) {
      const [open, high] = all(row(el, rule), 'a');
      expect(href(open)).toBe(`/findings?rule=${rule}`);
      expect(href(high)).toBe(`/findings?rule=${rule}&severity=HIGH`);
      expect(open.getAttribute('aria-label')).toBe(`${rule}, open: ${plain(open)}`);
      expect(high.getAttribute('aria-label')).toBe(`${rule}, open with high severity: ${plain(high)}`);
    }
    expect(plain(row(el, 'G03').querySelector('th'))).toBe('G03: Role binding that is not as approved No control ran: nothing was seen');
    expect(q(el, 'partial')).toBeNull();
    expect(q(el, 'unnamed')).toBeNull();
    expect(q(el, 'apart')).toBeNull();
  });

  it('shows beside each rule what it could not see', async () => {
    const { el } = await posture();
    expect(sight(el, 'G01')).toBe('Not all was judged: 21 objects not judged');
    expect(sight(el, 'G04')).toBe('Not all was judged: 1 of 1 controls not evaluable');
    expect(sight(el, 'G02')).toBe('No control ran: nothing was seen');
    expect(sight(el, 'G05')).toBe('These are the controls not evaluable');
  });

  it('says that a rule judged every object only if each of its controls and objects was judged', async () => {
    const controls: EvaluationDocument['controls'] = [{ rule: 'G01', source: 'corp-ad', evaluable: true, finding: null, outcomes: { COMPLIANT: 3 } }];
    const none = { controls: 1, controlsNotEvaluable: 0, objectsNotEvaluable: 0, openFindings: 0 };
    const { el } = await posture({
      findings: page([], counts(none)), evaluation: { ...evaluated(none), controls, notEvaluable: [], notEvaluableComplete: true },
    });
    expect([...cells(row(el, 'G01')), sight(el, 'G01')]).toEqual(['0', '0', 'Judged every object of its controls']);
    expect(text(el, 'total')).toBe('No open finding among what could be evaluated.');
    expect(q(el, 'blind-controls')).toBeNull();
  });

  it('says "no finding" only together with what could not be evaluated', async () => {
    const none = { openFindings: 0 };
    const { el } = await posture({ findings: page([], counts(none)), evaluation: evaluated(none) });
    expect(text(el, 'total')).toBe('No open finding among what could be evaluated. What could not be evaluated is not counted here.');
    expect(text(part(el, 'findings'), 'blind-spots')).toBe('1 of 2 controls and 21 objects could not be evaluated: nothing is known about their compliance.');
    expect(q(part(el, 'findings'), 'blind-spots')?.classList).toContain('notice');
    expect(el.textContent).not.toMatch(/all (is )?(fine|well|good)|healthy|score:|%/i);
  });

  it('shows what could not be evaluated also when the findings cannot be read, and the opposite', async () => {
    const { el } = await posture({ findings: failed(503) });
    expect(all(el, '[data-testid="api-error"]').length).toBe(1);
    expect(q(part(el, 'findings'), 'by-rule')).toBeNull();
    expect(plain(part(el, 'findings'))).not.toMatch(/\d+ open|No open finding/);
    expect(plain(q(el, 'not-seen'))).toContain('1 of 2 controls');
    TestBed.resetTestingModule();
    const other = (await posture({ evaluation: failed(503) })).el;
    expect(q(part(other, 'coverage'), 'api-error')).not.toBeNull();
    expect(q(other, 'not-seen')).toBeNull();
    expect([...cells(row(other, 'G01')), sight(other, 'G01')]).toEqual(['1', '1', 'What it could see is not known']);
    expect(all(other, '[data-testid="ages"] tbody tr td:last-child').map(plain)).toEqual(['Not known', 'Not known']);
    expect(text(part(other, 'findings'), 'blind-spots')).toContain('1 of 2 controls');
  });

  it.each(['findings', 'evaluation', 'sources', 'corrections'] as const)('leaves the other parts when the reading of the %s fails, and reads only that again', async (which) => {
    const { el, http, harness } = await posture({ [which]: failed(503) });
    const parts = { findings: 'findings', evaluation: 'coverage', sources: 'sources', corrections: 'corrections' };
    const lost = part(el, parts[which]);
    expect(all(el, '.panel [data-testid="api-error"]').length).toBe(1);
    expect(all(lost, 'table, dl, ul').length).toBe(0);
    expect(plain(lost)).not.toMatch(/\b0\b/);
    expect(text(el, 'announcement')).toContain('1 of 4 parts could not be read.');
    (q(lost, 'retry') as HTMLButtonElement).click();
    TestBed.tick();
    expect(document.activeElement).toBe(lost.querySelector('h3'));
    reply(http, which, USUAL[which]);
    http.verify();
    await settle(harness);
    expect(all(el, '[data-testid="api-error"]').length).toBe(0);
    expect(all(lost, 'table, dl, ul').length).toBeGreaterThan(0);
    expect(text(el, 'announcement')).not.toContain('could not be read');
  });

  it('says why each part cannot be read, in its own words', async () => {
    const { el } = await posture({ findings: failed(503), evaluation: failed(503), sources: failed(503), corrections: failed(503) });
    expect(text(part(el, 'findings'), 'api-error')).toContain('The history of the evaluations');
    expect(text(part(el, 'coverage'), 'api-error')).toContain('The history of the evaluations');
    expect(text(part(el, 'sources'), 'api-error')).toContain('How old the data are is not known.');
    expect(text(part(el, 'corrections'), 'api-error')).toContain('Corrections cannot be read now (503)');
    expect(text(part(el, 'corrections'), 'api-error')).toContain('Nothing was concluded');
  });

  it('says that corrections are not enabled, which is how a core is installed, and calls no reading failed', async () => {
    const { el } = await posture({ corrections: failed(404) });
    expect(text(part(el, 'corrections'), 'not-offered')).toMatch(/^This core does not offer corrections: they are not enabled\. .* This says nothing about the findings\.$/);
    expect(plain(part(el, 'corrections'))).not.toMatch(/\d|No correction was proposed/);
    expect(q(el, 'api-error')).toBeNull();
    expect(text(el, 'announcement')).not.toContain('could not be read');
    expect(cells(row(el, 'G01'))).toEqual(['1', '1']);
  });

  it.each(['findings', 'evaluation', 'sources'] as const)('takes a 404 for the %s as a failed reading', async (which) => {
    const { el } = await posture({ [which]: failed(404) });
    expect(all(el, '[data-testid="api-error"]').length).toBe(1);
    expect(q(el, 'not-offered')).toBeNull();
    expect(text(el, 'announcement')).toContain('1 of 4 parts could not be read.');
  });

  it('says once that the session is refused, shows no number, and asks again for everything', async () => {
    const p = await open('/posture');
    reply(p.http, 'findings', USUAL.findings);
    reply(p.http, 'evaluation', failed(403));
    const el = await settle(p.harness);
    expect(all(el, '[data-testid="api-error"]').length).toBe(1);
    expect(q(el, 'api-error')?.getAttribute('data-problem')).toBe('forbidden');
    expect(all(el, '.panel').length).toBe(0);
    expect(q(el, 'read-again')).toBeNull();
    expect(text(el, 'announcement')).toBe('');
  });

  it('never counts when nothing was ever evaluated', async () => {
    const { el } = await posture({ findings: NEVER, evaluation: NEVER_EVALUATED });
    expect(text(part(el, 'findings'), 'never-evaluated')).toContain('does not mean that there are no problems');
    expect(text(part(el, 'coverage'), 'never-evaluated')).toContain('Never evaluated');
    for (const id of ['total', 'by-rule', 'not-seen', 'blind-controls', 'evaluation-age', 'apart']) {
      expect(q(el, id), id).toBeNull();
    }
    expect(el.textContent).not.toMatch(/no open finding/i);
    expect(all(el, '[data-testid="ages"] tbody tr td:last-child').map(plain)).toEqual(['Not known', 'Not known']);
    expect(text(el, 'announcement')).toBe('Posture read. Never evaluated.');
  });

  it('says "at least" for a rule with more findings than one answer, and exactly how many for the others', async () => {
    const more = { openFindings: 413 };
    const { el } = await posture({
      findings: (rule: string) => ({ ...(ofRule(page(FOUND, counts(more)), rule) as FindingPage), next: rule === 'G03' ? 'c1' : null }), evaluation: evaluated(more),
    });
    expect(text(el, 'total')).toContain('413 open in all');
    expect(text(el, 'maybe-unnamed')).toContain('Not every finding was read here');
    expect(text(el, 'partial')).toBe('G03: more findings are open than one answer holds, and the most severe were read. The number is the least there can be.');
    expect(all(el, '[data-testid="by-rule"] tbody tr').map(cells)).toEqual([['1', '1'], ['1', '0'], ['At least 1', 'At least 1'], ['0', '0'], ['1', '0'], ['0', '0'], ['0', '0'], ['0', '0'], ['0', '0'], ['0', '0']]);
    expect(q(el, 'unnamed')).toBeNull();
  });

  it('keeps the numbers of the rules that were read when one was not, and reads only that again', async () => {
    const { el, http, harness } = await posture({ findings: except('G03', failed(503)) });
    const findings = part(el, 'findings');
    expect(text(findings, 'unread-rules')).toContain('The findings of G03 could not be read: their number is not known.');
    expect(text(findings, 'api-error')).toContain('The history of the evaluations');
    expect(all(el, '[data-testid="by-rule"] tbody tr').map(cells)).toEqual([['1', '1'], ['1', '0'], ['Not read', 'Not read'], ['0', '0'], ['1', '0'], ['0', '0'], ['0', '0'], ['0', '0'], ['0', '0'], ['0', '0']]);
    expect(row(el, 'G03').querySelector('a')?.getAttribute('aria-label')).toBe('G03, open: Not read');
    expect(text(el, 'total')).toContain('4 open in all');
    expect(q(el, 'unnamed')).toBeNull();
    expect(q(el, 'partial')).toBeNull();
    expect(text(el, 'announcement')).toContain('The findings of G03 could not be read. 4 open in all.');
    expect(text(el, 'announcement')).not.toContain('of 4 parts');
    (q(findings, 'retry') as HTMLButtonElement).click();
    TestBed.tick();
    expect(document.activeElement).toBe(findings.querySelector('h3'));
    reply(http, 'findings', USUAL.findings, ['G03']);
    http.verify();
    await settle(harness);
    expect(cells(row(el, 'G03'))).toEqual(['1', '1']);
    expect(q(el, 'unread-rules')).toBeNull();
    TestBed.resetTestingModule();
    const strange = (await posture({ findings: except('G02', { findings: 7 }) })).el;
    expect(text(strange, 'unread-rules')).toContain('G02');
    expect(text(part(strange, 'findings'), 'unknown-format')).toContain('Unexpected response');
    expect(cells(row(strange, 'G02'))).toEqual(['Not read', 'Not read']);
    expect(cells(row(strange, 'G01'))).toEqual(['1', '1']);
  });

  it('shows no number while the answer about one rule is missing', async () => {
    const p = await open('/posture');
    (['evaluation', 'sources', 'corrections'] as const).forEach((other) => reply(p.http, other, USUAL[other]));
    reply(p.http, 'findings', USUAL.findings, RULES.slice(1));
    const el = p.harness.routeNativeElement as HTMLElement;
    await vi.waitFor(() => {
      TestBed.tick();
      expect(q(el, 'ages')).not.toBeNull();
    });
    expect(text(part(el, 'findings'), 'loading')).toBe('Loading the findings…');
    expect(q(el, 'by-rule')).toBeNull();
    reply(p.http, 'findings', USUAL.findings, ['G01']);
    await settle(p.harness);
    expect(q(el, 'by-rule')).not.toBeNull();
  });

  it('does not put together the answers about two rules that are of different evaluations', async () => {
    const { el } = await posture({ findings: except('G04', page([], counts({ sequence: 6 }))) });
    expect(text(el, 'not-countable')).toContain('do not come from the same evaluation');
    expect(q(el, 'by-rule')).toBeNull();
    expect(q(el, 'total')).toBeNull();
    expect(q(el, 'apart')).toBeNull();
    expect(text(el, 'announcement')).not.toMatch(/open in all/);
  });

  it('does not count findings that were not asked for, or that the evaluation contradicts', async () => {
    const closed: Finding = { ...LEAVER, state: 'CLOSED', change: 'CLOSED_ABSENT' };
    const cases: [unknown, string][] = [
      [page([closed, BINDING, NO_OWNER, BLIND], counts()), 'were not asked for'],
      [except('G02', page([BINDING], counts())), 'were not asked for'],
      [page(FOUND, counts({ openFindings: 3 })), 'do not agree'],
      [except('G03', page([BINDING], counts(), 'c1')), 'do not agree'],
      [page([LEAVER], null), 'do not agree'],
    ];
    for (const [findings, why] of cases) {
      const { el } = await posture({ findings });
      expect(text(el, 'not-countable')).toContain(why);
      expect(href(q(el, 'not-countable')!.querySelector('a'))).toBe('/findings');
      expect(q(el, 'by-rule')).toBeNull();
      expect(q(el, 'total')).toBeNull();
      expect(text(el, 'announcement')).not.toMatch(/open in all/);
      TestBed.resetTestingModule();
    }
  });

  it('says that some findings are of none of its rules', async () => {
    const { el } = await posture({ findings: page(FOUND, counts({ openFindings: 6 })), evaluation: evaluated({ openFindings: 6 }) });
    expect(text(el, 'unnamed')).toContain('2 of them were in no answer about these rules');
  });

  describe('and rules that this console does not know', () => {
    const named = (rules: string[], more: Partial<EvaluationSummary> = {}): EvaluationDocument => {
      const doc = evaluated(more);
      return { ...doc, controls: doc.controls.map((c, i) => (rules[i] ? { ...c, rule: rules[i] as Finding['rule'] } : c)) };
    };
    const NEW = { ...LEAVER, id: 'n', rule: 'G11' as Finding['rule'] };
    const six = counts({ openFindings: 5 });
    async function withUnknown(answers: Partial<Answers>, rules: string[]) {
      const p = await open('/posture');
      const given = { ...USUAL, ...answers };
      (Object.keys(URLS) as (keyof Answers)[]).forEach((part) => reply(p.http, part, given[part]));
      await new Promise((done) => setTimeout(done));
      TestBed.tick();
      reply(p.http, 'findings', given.findings, rules);
      p.http.verify();
      return { ...p, el: await settle(p.harness) };
    }

    it('asks for their findings when the evaluation names them, and counts them like the others', async () => {
      const { el } = await withUnknown({ findings: page([...FOUND, NEW], six), evaluation: named(['G11'], { openFindings: 5 }) }, ['G11']);
      expect(all(el, '[data-testid="by-rule"] tbody tr').map((r) => r.getAttribute('data-rule'))).toEqual([...RULES, 'G11']);
      expect(cells(row(el, 'G11'))).toEqual(['1', '1']);
      expect(plain(row(el, 'G11').querySelector('th'))).toMatch(/^G11: Rule that this console does not know /);
      expect(href(row(el, 'G11').querySelector('a'))).toBe('/findings?rule=G11');
      expect(q(el, 'unnamed')).toBeNull();
    });

    it('counts them also when another rule has more findings than one answer', async () => {
      const more = { openFindings: 413 };
      const findings = (rule: string) => ({ ...(ofRule(page([...FOUND, NEW], counts(more)), rule) as FindingPage), next: rule === 'G03' ? 'c1' : null });
      const { el } = await withUnknown({ findings, evaluation: named(['G11'], more) }, ['G11']);
      expect(cells(row(el, 'G11'))).toEqual(['1', '1']);
      expect(text(el, 'maybe-unnamed')).toContain('also of a rule that this console does not know');
    });

    it('says when theirs could not be read, and reads only that again', async () => {
      const { el, http, harness } = await withUnknown({ findings: except('G11', failed(503)), evaluation: named(['G11']) }, ['G11']);
      expect(text(el, 'unread-rules')).toContain('The findings of G11 could not be read');
      expect(cells(row(el, 'G11'))).toEqual(['Not read', 'Not read']);
      (q(part(el, 'findings'), 'retry') as HTMLButtonElement).click();
      TestBed.tick();
      reply(http, 'findings', USUAL.findings, ['G11']);
      http.verify();
      await settle(harness);
      expect(cells(row(el, 'G11'))).toEqual(['0', '0']);
    });

    it('waits for the evaluation, which names them, but not for one that failed', async () => {
      const p = await open('/posture');
      (['findings', 'sources', 'corrections'] as const).forEach((other) => reply(p.http, other, USUAL[other]));
      const el = p.harness.routeNativeElement as HTMLElement;
      await vi.waitFor(() => {
        TestBed.tick();
        expect(q(el, 'ages')).not.toBeNull();
      });
      expect(q(el, 'by-rule')).toBeNull();
      reply(p.http, 'evaluation', failed(503));
      await settle(p.harness);
      expect(q(el, 'by-rule')).not.toBeNull();
    });

    it('takes from the evaluation only what has the form of a rule, each once', () => {
      const doc = evaluated();
      const of = (...rules: string[]) => unknownRules({ ...doc, controls: rules.map((rule) => ({ ...doc.controls[0], rule: rule as Finding['rule'] })) });
      expect(of('G12', 'G11', 'G01', 'G11', 'G10', 'x', 'G00', 'G9&rule=G01')).toEqual(['G11', 'G12']);
      expect(unknownRules(null)).toEqual([]);
    });
  });

  it('does not put the findings of one evaluation beside the coverage of another', async () => {
    const { el } = await posture({ evaluation: evaluated({ sequence: 6 }) });
    expect(text(el, 'apart')).toContain('Two different evaluations');
    expect([...cells(row(el, 'G01')), sight(el, 'G01')]).toEqual(['1', '1', 'What it could see is not known']);
    expect(text(part(el, 'findings'), 'evaluation-line')).toContain('Evaluation 5');
    expect(text(part(el, 'coverage'), 'evaluation-line')).toContain('Evaluation 6');
    TestBed.resetTestingModule();
    expect(q((await posture({ findings: NEVER })).el, 'apart')).not.toBeNull();
  });

  it('shows no coverage of an evaluation that contradicts itself', async () => {
    const { el } = await posture({ evaluation: { ...evaluated(), controls: [] } });
    expect(text(part(el, 'coverage'), 'doubtful')).toContain('contradicts itself');
    expect(q(el, 'not-seen')).toBeNull();
    expect(q(el, 'blind-controls')).toBeNull();
    expect(sight(el, 'G01')).toBe('What it could see is not known');
    expect(all(el, '[data-testid="ages"] tbody tr td:last-child').map(plain)).toEqual(['Not known', 'Not known']);
  });

  it('lists the controls that could not see, with their reason and the objects left out', async () => {
    const off = { rule: 'G02', source: 'finance-db', evaluable: false, enabled: false, finding: null, outcomes: {} } as const;
    const silent = { rule: 'G03', source: 'k8s-lab', evaluable: false, finding: null, outcomes: {} } as const;
    const more = { controls: 4, controlsNotEvaluable: 3, controlsDisabled: 1 };
    const { el } = await posture({ findings: page(FOUND, counts(more)), evaluation: { ...evaluated(more), controls: [...LATEST.controls, off, silent] } });
    expect(plain(q(el, 'not-seen'))).toBe('Controls not evaluable3 of 4 controlsOf these, switched off1 in the declarationsObjects not judged21 objects');
    expect(all(q(el, 'not-seen') as HTMLElement, 'a').map(href)).toEqual(Array(3).fill('/findings/evaluation'));
    expect(rows(el, 'blind-controls').map(plain).map((t) => t.replace(/ /g, ''))).toEqual([
      'G04:Privilegedgroupwhosemembersarenotasapprovedcorp-ad0Finding', 'G02:Identitywithoutavalidownerfinance-db0Switchedoff', 'G03:Rolebindingthatisnotasapprovedk8s-lab0Notreported',
    ]);
    const why = q(el, 'blind-controls')!.querySelector('a');
    expect(href(why)).toBe(`/findings/detail?id=${BLIND.id}`);
    expect(why?.getAttribute('aria-label')).toBe('Finding: why G04 is not evaluable on corp-ad');
    TestBed.resetTestingModule();
    const { el: one } = await posture({ findings: page(FOUND, counts({ objectsNotEvaluable: 1 })), evaluation: { ...evaluated({ objectsNotEvaluable: 1 }), controls: [{ ...LATEST.controls[0], outcomes: { NOT_EVALUABLE: 1 } }, LATEST.controls[1]], notEvaluableComplete: true } });
    expect(plain(q(one, 'not-seen'))).toContain('1 object');
    expect(plain(q(one, 'not-seen'))).not.toContain('1 objects');
    expect(sight(one, 'G01')).toContain('1 object not judged');
    expect(q(one, 'switched-off')).toBeNull();
  });

  it('says which sources changed after the evaluation, how old each is, and how old the evaluation is', async () => {
    const [ad, hr] = LAB_SOURCES.sources;
    const at = (hours: number) => new Date(Date.parse(LAB_SOURCES.context.evaluatedAt) - hours * 3_600_000).toISOString();
    const more = { evaluatedAt: at(3), sourcesChangedSince: ['hr'] };
    const evaluation = evaluated(more);
    evaluation.evaluation!.epochs = { [ad.source]: ad.epoch, [hr.source]: 'another' };
    evaluation.controls = [evaluation.controls[0], { ...evaluation.controls[1], source: hr.source }];
    const stale = { ...hr, freshness: { ...hr.freshness!, state: 'STALE', age: 'PT49H3M2.5S', threshold: 'PT24H' } };
    const bare = { ...hr, source: 'files', configured: false, freshness: null, latestComplete: null, health: 'NEVER_RUN' };
    const { el } = await posture({ findings: page(FOUND, counts(more)), evaluation, sources: { ...LAB_SOURCES, sources: [ad, stale, bare] } });
    expect(rows(el, 'ages').map((r) => cells(r))).toEqual([
      ['FRESH15 min old, limit 6 h', '2026-12-21T21:59:50.383688Z', 'SUCCEEDING', 'Judged on these data'],
      ['STALE2 days 1 h old, limit 1 day', hr.latestComplete!.closedAt, 'SUCCEEDING', 'Changed since: judged on other data'],
      ['Not reportedAge not known', 'None', 'NEVER_RUN', 'Not used by it'],
    ]);
    expect(rows(el, 'ages').map((r) => plain(r.querySelector('th')))).toEqual(['corp-ad', 'hr', 'files No longer configured']);
    expect(all(el, '[data-testid="ages"] a').map(href)).toEqual(['/sources/corp-ad', '/sources/hr', '/sources/files']);
    expect(text(el, 'evaluation-age')).toBe('It was made 3 h before the sources below were read.');
    expect(text(part(el, 'findings'), 'outdated')).toContain('Changed since: hr.');
    expect(plain(part(el, 'sources'))).toContain(`State at ${LAB_SOURCES.context.evaluatedAt}`);
    TestBed.resetTestingModule();
    const later = await posture({ sources: { ...LAB_SOURCES, sources: [] } });
    expect(text(later.el, 'no-source')).toContain('nothing is observed');
    expect(q(later.el, 'evaluation-age')).toBeNull();
  });

  it('groups the corrections by how they stand, what went wrong first, each with its own list', async () => {
    const { el } = await posture();
    const groups = all(q(el, 'standings') as HTMLElement, 'details');
    const listed = groups.map((g) => all(g as HTMLElement, 'ul a').map(href));
    expect(listed.flat().sort()).toEqual(LIST.remediations.map((r) => `/corrections/detail?id=${r.operation}`).sort());
    groups.forEach((g, i) => expect(plain(g.querySelector('summary strong'))).toBe(`${listed[i].length}`));
    const titles = groups.map((g) => plain(g.querySelector('summary')));
    expect(titles[0]).toContain('Not corrected');
    expect(titles.at(-1)).toContain('Verified: the access is gone');
    expect(q(el, 'older-corrections')).toBeNull();
    TestBed.resetTestingModule();
    const none = (await posture({ corrections: { ...LIST, remediations: [] } })).el;
    expect(text(none, 'no-correction')).toBe('No correction was proposed. This says nothing about the findings.');
  });

  it('says "at least" when older corrections are not in the list', async () => {
    const many: RemediationList = { ...LIST, remediations: Array.from({ length: MOST_CORRECTIONS }, (_, i) => ({ ...LIST.remediations[0], operation: `3f0c1d52-7a34-4c0e-9a51-${String(i).padStart(12, '0')}` })) };
    const { el } = await posture({ corrections: many });
    expect(text(el, 'older-corrections')).toContain('Older ones are not counted');
    expect(plain(q(el, 'standings')!.querySelector('summary strong'))).toBe('At least 100');
  });

  it.each([
    ['findings', { ...page(FOUND, counts()), findings: undefined }], ['findings', { ...page(FOUND, counts()), findings: [{ ...LEAVER, rule: 7 }] }],
    ['findings', { ...page(FOUND, counts()), findings: [{ ...LEAVER, object: null }] }], ['findings', { ...page(FOUND, counts()), next: undefined }],
    ['findings', page(FOUND, { ...counts(), openFindings: -1 })], ['findings', page(FOUND, { ...counts(), evaluatedAt: 'yesterday' })],
    ['findings', page(FOUND, { ...counts(), controlsNotEvaluable: undefined } as never)], ['findings', page(FOUND, { ...counts(), sourcesChangedSince: null } as never)],
    ['findings', page(FOUND, { ...counts(), controlsDisabled: 'one' } as never)], ['findings', []],
    ['evaluation', { ...evaluated(), controls: null }], ['evaluation', { ...evaluated(), controls: [{ ...LATEST.controls[0], outcomes: { NOT_EVALUABLE: '21' } }, LATEST.controls[1]] }],
    ['evaluation', { ...evaluated(), controls: [{ ...LATEST.controls[0], evaluable: 'yes' }, LATEST.controls[1]] }], ['evaluation', { ...evaluated(), controls: [{ ...LATEST.controls[0], finding: 7 }, LATEST.controls[1]] }],
    ['evaluation', { ...evaluated(), notEvaluable: undefined }], ['evaluation', { ...evaluated(), notEvaluableComplete: undefined }],
    ['evaluation', { ...evaluated(), evaluation: { ...evaluated().evaluation, epochs: undefined } }], ['evaluation', { ...evaluated(), evaluation: undefined }],
    ['sources', { ...LAB_SOURCES, sources: undefined }], ['sources', { ...LAB_SOURCES, context: {} }],
    ['sources', { ...LAB_SOURCES, sources: [{ ...LAB_SOURCES.sources[0], health: null }] }], ['sources', { ...LAB_SOURCES, sources: [{ ...LAB_SOURCES.sources[0], freshness: {} }] }],
    ['sources', { ...LAB_SOURCES, sources: [{ ...LAB_SOURCES.sources[0], latestComplete: undefined }] }], ['sources', { ...LAB_SOURCES, sources: [{ ...LAB_SOURCES.sources[0], configured: undefined }] }],
    ['corrections', {}], ['corrections', { remediations: [{ operation: 'x' }] }],
  ] as [keyof Answers, unknown][])('does not count an answer of the %s in a form it does not know (%#)', async (which, answer) => {
    const { el } = await posture({ [which]: which === 'findings' ? () => answer : answer });
    const parts = { findings: 'findings', evaluation: 'coverage', sources: 'sources', corrections: 'corrections' };
    const lost = part(el, parts[which]);
    expect(text(lost, 'unknown-format')).toMatch(/^Unexpected response.* It is not known (which findings there are|what could not be evaluated|how old the data are|which corrections there are)\.$/);
    expect(all(lost, 'table, dl, ul').length).toBe(0);
    expect(all(el, '[data-testid="unknown-format"]').length).toBe(1);
    expect(text(el, 'announcement')).toContain('1 of 4 parts could not be read.');
  });

  it('announces from a region that is always there, and reads everything again without losing the focus', async () => {
    const p = await open('/posture');
    const el = p.harness.routeNativeElement as HTMLElement;
    const region = q(el, 'announcement');
    expect(text(el, 'announcement')).toBe('Loading the posture');
    expect(all(el, '[data-testid="loading"]').map(plain)).toEqual(['Loading the findings…', 'Loading the latest evaluation…', 'Loading the sources…', 'Loading the corrections…']);
    (Object.keys(URLS) as (keyof Answers)[]).forEach((part) => void reply(p.http, part, USUAL[part]));
    await settle(p.harness);
    expect(q(el, 'announcement')).toBe(region);
    expect(text(el, 'announcement')).toBe('Posture read. 4 open in all. 1 of 2 controls and 21 objects could not be evaluated: nothing is known about their compliance.');
    const again = q(el, 'read-again') as HTMLButtonElement;
    again.focus();
    again.click();
    TestBed.tick();
    expect(document.activeElement).toBe(again);
    (Object.keys(URLS) as (keyof Answers)[]).forEach((part) => reply(p.http, part, part === 'findings' ? page([], counts({ openFindings: 0 })) : part === 'evaluation' ? evaluated({ openFindings: 0 }) : USUAL[part]));
    p.http.verify();
    await settle(p.harness);
    expect(text(el, 'total')).toContain('No open finding');
  });

  it('shows by its code a character that hides or reverses text', async () => {
    const sources = { ...LAB_SOURCES, sources: LAB_SOURCES.sources.slice(0, 1) };
    const documents: Partial<Answers>[] = [
      ...overridden(LATEST.controls[1]).map(([, c]) => ({ evaluation: { ...evaluated(), controls: [LATEST.controls[0], c] } })),
      ...overridden(sources).map(([, d]) => ({ sources: d })),
      ...overridden({ ...LIST, remediations: LIST.remediations.slice(0, 1) }).map(([, d]) => ({ corrections: d })),
      { findings: page(FOUND, counts({ sourcesChangedSince: ['a\u202Eb'] })) },
    ];
    for (const answers of documents) {
      const { el } = await posture(answers);
      expect(carriesOverride(el), JSON.stringify(answers).slice(0, 200)).toBe(false);
      TestBed.resetTestingModule();
    }
  }, 60_000);

  it('counts the answers of the real core as they are', async () => {
    const { el } = await posture({ findings: LAB.LAB_OPEN, evaluation: LAB.LAB_LATEST, corrections: LAB_LIST_CLOSED });
    const listed = (rule: string, high = false) => LAB.LAB_OPEN.findings.filter((f) => f.rule === rule && (!high || f.severity === 'HIGH')).length;
    for (const rule of RULES) {
      expect(cells(row(el, rule)).slice(0, 2)).toEqual([`${listed(rule)}`, `${listed(rule, true)}`]);
    }
    expect(q(el, 'apart')).toBeNull();
    expect(sight(el, 'G02')).toBe('Not all was judged: 1 of 3 controls not evaluable, 21 objects not judged');
    expect(rows(el, 'blind-controls').length).toBe(4);
  });
});

describe('Posture, with the answers that the core gave', () => {
  /** The core that was recorded had no G06, G07, G08 and G09. With none declared, a later one answers with the same evaluation and no finding. */
  const later = (findings: Record<string, FindingPage> | undefined) => (findings ? { ...findings['G01'], findings: [], next: null } : undefined);
  const recorded = (state: string, more: Partial<Answers> = {}): Answers => {
    const documents = RECORDED as unknown as Record<string, unknown>;
    const findings = documents[`${state}_FINDINGS`] as Record<string, FindingPage> | undefined;
    const others = (['evaluation', 'sources', 'corrections'] as const).map((k) => [k, documents[`${state}_${k.toUpperCase()}`]]);
    return { ...(Object.fromEntries(others) as unknown as Answers), findings: (rule: string) => findings?.[rule] ?? later(findings), ...more };
  };
  const byRuleShown = (el: HTMLElement) => all(el, '[data-testid="by-rule"] tbody tr').map(cells);
  const since = (el: HTMLElement) => all(el, '[data-testid="ages"] tbody tr td:last-child').map(plain);

  it('a core that never evaluated: no number of findings', async () => {
    const { el } = await posture(recorded('NEVER_EVALUATED', { corrections: failed(404) }));
    expect(text(part(el, 'findings'), 'never-evaluated')).toContain('Never evaluated');
    expect(q(el, 'by-rule')).toBeNull();
    expect(since(el)).toEqual(['Not known', 'Not known']);
    expect(q(el, 'not-offered')).not.toBeNull();
  });

  it('no finding: each rule says whether it could see', async () => {
    const { el } = await posture(recorded('NO_FINDINGS'));
    expect(text(el, 'total')).toBe('No open finding among what could be evaluated.');
    expect(byRuleShown(el)).toEqual(Array(10).fill(['0', '0']));
    const ran = new Set<string>(RECORDED.NO_FINDINGS_EVALUATION.controls.map((c) => c.rule));
    for (const rule of RULES.filter((r) => r !== 'G05')) {
      expect(sight(el, rule), rule).toBe(ran.has(rule) ? 'Judged every object of its controls' : 'No control ran: nothing was seen');
    }
  });

  it('old sources and 232 findings: exact numbers beside the one that is a part, and the controls that could not see', async () => {
    const { el } = await posture(recorded('OLD_SOURCES'));
    expect(text(el, 'total')).toContain('232 open in all');
    expect(byRuleShown(el)).toEqual([['0', '0'], ['0', '0'], ['At least 200', 'At least 200'], ['0', '0'], ['2', '0'], ['0', '0'], ['0', '0'], ['0', '0'], ['0', '0'], ['0', '0']]);
    expect(text(el, 'partial')).toMatch(/^G03: more findings are open/);
    expect(plain(q(el, 'not-seen'))).toBe('Controls not evaluable2 of 3 controlsObjects not judged277 objects');
    expect(rows(el, 'blind-controls').length).toBe(2);
    expect(rows(el, 'ages').map((r) => plain(r.querySelector('strong')))).toEqual(['FRESH', 'STALE']);
    expect(sight(el, 'G03')).toContain('Not all was judged');
    expect(all(q(el, 'standings') as HTMLElement, 'summary strong').map(plain)).toEqual(['1', '1']);
  });

  it('one finding whose correction ended', async () => {
    const { el } = await posture(recorded('ACCESS_REMAINS_FOUND'));
    expect(byRuleShown(el)[2]).toEqual(['1', '1']);
    expect(all(q(el, 'standings') as HTMLElement, 'summary strong').map(plain)).toEqual(['1']);
  });

  it('a source that was read and that no rule looks at: it was not judged', async () => {
    // A PostgreSQL server that the declarations do not name, as the live check found it: its epoch is in the evaluation, and no control is.
    const evaluation = structuredClone(RECORDED.OLD_SOURCES_EVALUATION);
    const sources = structuredClone(RECORDED.OLD_SOURCES_SOURCES);
    const server = { ...structuredClone(sources.sources[0]), source: 'postgresql-lab', epoch: 'e'.repeat(64) };
    sources.sources.push(server);
    evaluation.evaluation!.epochs[server.source] = server.epoch;
    const { el } = await posture(recorded('OLD_SOURCES', { evaluation, sources }));
    expect(since(el).at(-1)).toBe('Read, but no rule judged it');
    expect(since(el).slice(0, -1)).not.toContain('Read, but no rule judged it');
  });

  it('a source that changed after the evaluation: it was judged on other data', async () => {
    const { el } = await posture(recorded('CHANGED_SINCE', { findings: failed(503), corrections: failed(404) }));
    expect(since(el)).toEqual(['Judged on these data', 'Changed since: judged on other data']);
    expect(all(el, '[data-testid="api-error"]').length).toBe(1);
  });
});

describe('What the posture page counts', () => {
  it('writes durations for people, and does not guess the others', () => {
    const cases: [string | null | undefined, string | null][] = [
      ['PT15M15.28S', '15 min'], ['PT6H', '6 h'], ['PT49H3M', '2 days 1 h'], ['PT24H', '1 day'], ['PT1H5M', '1 h 5 min'], ['PT59.9S', 'less than 1 min'],
      ['PT0S', 'less than 1 min'], ['PT', null], ['P1D', null], ['PT-5M', null], ['', null], [null, null], [undefined, null],
    ];
    cases.forEach(([value, expected]) => expect(spanText(value), `${value}`).toBe(expected));
  });

  it('gives no time between two instants in the wrong order', () => {
    expect(between('2026-12-24T10:00:00Z', '2026-12-24T09:59:00Z')).toBeNull();
    expect(between('2026-12-24T10:00:00Z', '2026-12-24T10:00:00Z')).toBe('less than 1 min');
    expect(between('2026-12-24T10:00:00Z', '2026-12-25T11:30:00Z')).toBe('1 day 1 h');
  });

  it('takes two answers for one evaluation only if every count agrees', () => {
    expect(together(null, null)).toBe(true);
    expect(together(EVALUATION, null)).toBe(false);
    expect(together(EVALUATION, { ...EVALUATION, sourcesChangedSince: ['hr'] })).toBe(true);
    for (const key of ['sequence', 'controls', 'controlsNotEvaluable', 'objectsNotEvaluable', 'openFindings'] as const) {
      expect(together(EVALUATION, { ...EVALUATION, [key]: EVALUATION[key] + 1 }), key).toBe(false);
    }
    expect(together(EVALUATION, { ...EVALUATION, evaluatedAt: '2026-12-24T00:00:00Z' })).toBe(false);
  });

  it('says that the objects of a rule are only a part when the controls name fewer than the evaluation counts', () => {
    const doc: EvaluationDocument = { ...evaluated({ objectsNotEvaluable: 30 }) };
    expect(coverageOf('G01', doc).objects).toEqual({ number: 21, exact: false });
    expect(coverageOf('G04', doc).objects).toEqual({ number: null, exact: false });
    expect(usable(NEVER_EVALUATED)).toBe(false);
    expect(usable(null)).toBe(false);
  });

  it('knows how many findings have high severity also from a part of the list, once a lower severity was met', () => {
    const highOf = (findings: Finding[], next: string | null) => {
      const counted = tally([{ rule: 'G03', page: page(findings, counts({ openFindings: 90 }), next) }]);
      return counted?.problem === null ? counted.rules[0].high : counted;
    };
    const low: Finding = { ...BINDING, severity: 'LOW' };
    expect(highOf([BINDING, BINDING], 'c')).toEqual({ number: 2, exact: false });
    expect(highOf([BINDING, low], 'c')).toEqual({ number: 1, exact: true });
    expect(highOf([low], 'c')).toEqual({ number: 0, exact: true });
    expect(highOf([low, BINDING], 'c')).toEqual({ number: 1, exact: false });
    expect(highOf([BINDING, low], null)).toEqual({ number: 1, exact: true });
    expect(highOf([low, { ...BINDING, severity: 'CRITICAL' } as unknown as Finding], null)).toEqual({ number: null, exact: false });
  });

  it('puts the answers about the rules together only if at least one was read', () => {
    expect(tally(RULES.map((rule) => ({ rule, page: null })))).toBeNull();
    expect(tally([{ rule: 'G04', page: page([MEMBER], counts({ openFindings: 1 })) }])).toMatchObject({ problem: null, others: 0, rules: [{ rule: 'G04', open: { number: 1, exact: true } }] });
    expect(tally([{ rule: 'G01', page: page([], CLEAR) }])).toMatchObject({ problem: null, others: 0 });
    expect(tally([{ rule: 'G01', page: { ...NEVER, next: 'c1' } }])).toEqual({ problem: 'disagrees' });
  });

  it('takes a source for the same data only if its epoch is the same and the core reports no change', () => {
    const s = LAB_SOURCES.sources[0];
    const control = { ...LATEST.controls[0], source: s.source };
    const e = { ...LATEST.evaluation!, epochs: { [s.source]: s.epoch }, sourcesChangedSince: [] as string[] };
    const doc: EvaluationDocument = { ...LATEST, evaluation: e, controls: [control] };
    expect(sinceEvaluation(s, doc)).toBe('same');
    expect(sinceEvaluation(s, { ...doc, evaluation: { ...e, sourcesChangedSince: [s.source] } })).toBe('changed');
    expect(sinceEvaluation({ ...s, epoch: 'other' }, doc)).toBe('changed');
    expect(sinceEvaluation({ ...s, source: 'constructor' }, doc)).toBe('not-used');
  });

  it('does not call judged a source that was read and that no rule looks at, whatever happened to it since', () => {
    const s = LAB_SOURCES.sources[0];
    const control = { ...LATEST.controls[0], source: s.source };
    const e = { ...LATEST.evaluation!, epochs: { [s.source]: s.epoch, other: 'e' }, sourcesChangedSince: [] as string[] };
    for (const controls of [[], [{ ...control, source: 'other' }], [{ ...control, enabled: false }]]) {
      expect(sinceEvaluation(s, { ...LATEST, evaluation: e, controls })).toBe('not-judged');
      expect(sinceEvaluation({ ...s, epoch: 'other' }, { ...LATEST, evaluation: { ...e, sourcesChangedSince: [s.source] }, controls })).toBe('not-judged');
    }
    expect(sinceEvaluation(s, { ...LATEST, evaluation: e, controls: [{ ...control, enabled: false }, { ...control, rule: 'G02' }] }), 'one of two is on').toBe('same');
  });

  it('puts what is not understood before everything else', () => {
    const strange = { ...LIST.remediations[0], state: 'PAUSED' } as unknown as RemediationList['remediations'][0];
    expect(byStanding([...LIST.remediations, strange])[0].standing.tone).toBe('unrecognised');
  });
});
