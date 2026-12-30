/* The history of the evaluations (FR-103, UIR-012) through the real router, interceptor and HTTP testing backend. */
import { HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { ATTEMPT_PAGE, EVALUATION_PAGE, PAST_EVALUATION, violations } from '../../testing/contract-schema';
import * as DOC from '../../testing/evaluation-history-documents';
import { NEVER_EVALUATED } from '../../testing/governance-documents';
import { all, carriesOverride, open, overridden, q, rows, settle } from '../../testing/page-harness';
import { LATEST_EVALUATION_URL } from './governance-api';
import { ATTEMPTS_URL, EVALUATIONS_URL, PAGE_SIZE, evaluationNumber, isAttemptPage, isEvaluationPage, isPastEvaluationDocument } from './history-api';
import { attemptReason } from './history-text';
import { AttemptPage, EvaluationAttempt, EvaluationPageDocument, PastEvaluationDocument } from './history.models';

const plain = (e: Element | null) => (e?.textContent ?? '').replace(/\s+/g, ' ').trim();
const text = (el: HTMLElement, id: string) => plain(q(el, id));
const click = (el: HTMLElement, id: string) => (q(el, id) as HTMLButtonElement).click();
const cells = (r: Element) => [...r.children].map(plain);
const href = (e: Element | null) => e?.getAttribute('href');

type Opened = Awaited<ReturnType<typeof open>>;
type Failure = { status: number };
const isFailure = (a: unknown): a is Failure => typeof a === 'object' && a !== null && Object.keys(a).join() === 'status';

/** Answers the only request under way to that address, and gives it back. */
function reply(http: HttpTestingController, url: string, answer: unknown) {
  const request = http.expectOne((r) => r.url === url);
  if (isFailure(answer)) request.flush(null, { status: answer.status, statusText: 'Failed' });
  else request.flush(answer as object);
  return request.request;
}

async function answered(p: Opened, url: string, answer: unknown) {
  const request = reply(p.http, url, answer);
  return { ...p, request, el: await settle(p.harness) };
}
const attempts = async (answer: unknown = DOC.ATTEMPTS) => answered(await open('/findings/attempts'), ATTEMPTS_URL, answer);
const evaluations = async (answer: unknown = DOC.EVALUATIONS) => answered(await open('/findings/evaluations'), EVALUATIONS_URL, answer);
const past = async (number: number, answer: unknown) => answered(await open(`/findings/evaluations/${number}`), `${EVALUATIONS_URL}/${number}`, answer);
async function latest(attempt: unknown, evaluation: unknown = DOC.LATEST_4) {
  const p = await open('/findings/evaluation');
  const request = reply(p.http, ATTEMPTS_URL, attempt);
  reply(p.http, LATEST_EVALUATION_URL, evaluation);
  return { ...p, request, el: await settle(p.harness) };
}
/** Presses a button that asks for something, and answers it. */
async function press(p: Opened & { el: HTMLElement }, id: string, url: string, answer: unknown) {
  click(p.el, id);
  TestBed.tick();
  return answered(p, url, answer);
}
const one = (a: Partial<EvaluationAttempt>, next: string | null = 'n'): AttemptPage => ({ attempts: [{ ...DOC.ATTEMPT_RECORDED.attempts[0], ...a }], next });
const of = <T>(document: T, change: (copy: T) => void): T => {
  const copy = structuredClone(document);
  change(copy);
  return copy;
};
const NOT_AN_EMPTY_LIST = 'This is not an empty list: conclude nothing from it.';

describe('Read again', () => {
  /** Presses it with the keyboard: it stays where it is, and keeps the focus. */
  const again = (p: Opened & { el: HTMLElement }) => {
    document.body.appendChild(p.harness.fixture.nativeElement);
    const button = q(p.el, 'read-again') as HTMLButtonElement;
    expect(plain(button)).toBe('Read again');
    button.focus();
    button.click();
    TestBed.tick();
    return () => {
      expect(document.activeElement).toBe(button);
      expect(button.isConnected).toBe(true);
    };
  };
  const asked = (p: Opened) => p.http.match(() => true).filter((r) => !r.cancelled).map((r) => r.request.url);

  it('reads the latest attempt and the latest evaluation, each once, and says when the answer is there', async () => {
    const p = await latest(DOC.ATTEMPT_RECORDED, NEVER_EVALUATED);
    expect(text(p.el, 'newer')).toContain('Read again');
    expect(text(p.el, 'announcement')).toBe('Never evaluated');
    const kept = again(p);
    p.harness.detectChanges();
    expect(text(p.el, 'announcement')).toBe('Loading the evaluation');
    reply(p.http, ATTEMPTS_URL, DOC.ATTEMPT_RECORDED);
    reply(p.http, LATEST_EVALUATION_URL, DOC.LATEST_2);
    await settle(p.harness);
    p.http.verify();
    expect(q(p.el, 'newer')).toBeNull();
    expect(q(p.el, 'never-evaluated')).toBeNull();
    expect(text(p.el, 'announcement')).toBe('Evaluation 2 shown');
    kept();
  });

  it('reads both also after both failed, and announces no failure as a result', async () => {
    const p = await latest({ status: 503 }, { status: 503 });
    expect(text(p.el, 'announcement')).toBe('');
    again(p);
    expect(asked(p).sort()).toEqual([ATTEMPTS_URL, LATEST_EVALUATION_URL].sort());
  });

  it.each([
    ['attempts', () => attempts(DOC.ATTEMPTS_FIRST), ATTEMPTS_URL, DOC.ATTEMPTS_FIRST, DOC.ATTEMPTS_SECOND],
    ['evaluations', () => evaluations(DOC.EVALUATIONS_FIRST), EVALUATIONS_URL, DOC.EVALUATIONS_FIRST, DOC.EVALUATIONS_SECOND],
  ])('reads the first page of the %s, once, from the first page and from a later one', async (_, start, url, first, second) => {
    const p = await start();
    const before = text(p.el, 'announcement');
    let kept = again(p);
    p.harness.detectChanges();
    expect(text(p.el, 'announcement')).toContain('Loading');
    expect((await answered(p, url, first)).request.params.has('cursor')).toBe(false);
    p.http.verify();
    expect(text(p.el, 'announcement')).toBe(before);
    kept();
    expect((await press(p, 'next', url, second)).request.params.has('cursor')).toBe(true);
    kept = again(p);
    expect((await answered(p, url, first)).request.params.has('cursor')).toBe(false);
    p.http.verify();
    expect(q(p.el, 'previous')?.hasAttribute('disabled') ?? true).toBe(true);
    kept();
  });

  it.each([
    ['attempts', () => attempts({ status: 403 }), [ATTEMPTS_URL]],
    ['evaluations', () => evaluations({ status: 403 }), [EVALUATIONS_URL]],
    ['latest evaluation', () => latest(DOC.ATTEMPT_RECORDED, { status: 403 }), [ATTEMPTS_URL, LATEST_EVALUATION_URL]],
  ])('reads the %s also after a refusal, once', async (_, start, urls) => {
    const p = await start();
    again(p);
    expect(asked(p).sort()).toEqual([...urls].sort());
  });

  it('reads the first findings of an evaluation of before, from a later page of them', async () => {
    const p = await past(3, DOC.PAST_3_FIRST);
    const url = `${EVALUATIONS_URL}/3`;
    expect((await press(p, 'next', url, DOC.PAST_3_SECOND)).request.params.has('cursor')).toBe(true);
    again(p);
    expect((await answered(p, url, DOC.PAST_3_FIRST)).request.params.has('cursor')).toBe(false);
    p.http.verify();
  });

  it('does not announce as shown an answer that is refused', async () => {
    const p = await past(3, DOC.PAST_1);
    expect(q(p.el, 'malformed')).not.toBeNull();
    expect(q(p.el, 'announcement')?.getAttribute('role')).toBe('status');
    expect(text(p.el, 'announcement')).toBe('');
  });

  it('reads an evaluation of before, and not its attempt', async () => {
    const p = await past(1, DOC.PAST_1);
    again(p);
    expect(asked(p)).toEqual([`${EVALUATIONS_URL}/1`]);
  });
});

describe('How the latest attempt ended, beside the latest evaluation', () => {
  const panel = (el: HTMLElement) => q(el, 'latest-attempt') as HTMLElement;
  const said = (el: HTMLElement) => all(panel(el), 'p').map(plain).join(' ');

  it('asks for one attempt, and says of the recorded one which evaluation it is', async () => {
    const { el, request, http } = await latest(DOC.ATTEMPT_RECORDED, DOC.LATEST_2);
    http.verify();
    expect(request.params.get('limit')).toBe('1');
    expect(said(el)).toBe('Began at 2026-12-25T01:51:31.067067Z. Recorded, evaluation 2.');
    expect(panel(el).classList).not.toContain('notice');
    expect(el.textContent).toContain('An evaluation that never started leaves no attempt here');
    expect(all(el, 'idv-latest-attempt a').map(href)).toEqual(['/findings/attempts']);
  });

  it.each([
    ['refused', DOC.ATTEMPT_REFUSED, 'Began at 2026-12-25T01:51:31.405426Z. Refused: no evaluation was recorded. The declarations and the configuration name different sources of the people. people-source-is-not-the-authoritative-source What follows is evaluation 4, which this attempt did not record.'],
    ['failed', DOC.ATTEMPT_FAILED, 'Began at 2026-12-25T01:51:31.832523Z. Failed: no evaluation was recorded. The database did not answer, or refused a statement. database-error What follows is evaluation 4, which this attempt did not record.'],
  ])('one that was %s stands out, with its reason, and is not said to be of the evaluation below', async (_, document, expected) => {
    const { el } = await latest(document);
    expect(said(el)).toBe(expected);
    expect(panel(el).classList).toContain('notice');
    expect(q(el, 'controls')).not.toBeNull();
  });

  it('one whose outcome is not on record is neither failed nor under way', async () => {
    const { el } = await latest(DOC.ATTEMPT_OUTCOME_NOT_RECORDED);
    expect(said(el)).toBe('Began at 2026-12-25T01:51:32.983831Z. Outcome not recorded. It is still running, it was stopped, or it failed and that could not be written: the ledger cannot tell which.');
    expect(panel(el).classList).toContain('notice');
    expect(said(el)).not.toMatch(/Failed|no evaluation was recorded/);
  });

  it('a state that the console does not know is not a success', async () => {
    const { el } = await latest(one({ state: 'PAUSED' }), DOC.LATEST_2);
    expect(said(el)).toContain('PAUSED');
    expect(said(el)).toContain('Do not take it for a success');
    expect(panel(el).classList).toContain('notice');
  });

  it('a recorded one with a higher number asks to read again, and with a lower one contradicts nothing', async () => {
    const { el: higher } = await latest(one({ evaluation: 5 }));
    expect(text(higher, 'newer')).toBe('It was recorded after this page was read. Read again to see it.');
    expect(q(higher, 'other-attempt')).toBeNull();
    TestBed.resetTestingModule();
    const { el: lower } = await latest(DOC.ATTEMPT_RECORDED);
    expect(text(lower, 'other-attempt')).toBe('Evaluation 4, shown here, was recorded later, by an attempt that began earlier or whose start is not on record.');
    expect(q(lower, 'newer')).toBeNull();
    TestBed.resetTestingModule();
    const { el: first } = await latest(DOC.ATTEMPT_RECORDED, NEVER_EVALUATED);
    expect(text(first, 'newer')).toContain('Read again to see it.');
    TestBed.resetTestingModule();
    const { el: unread } = await latest(DOC.ATTEMPT_RECORDED, { status: 503 });
    expect(said(unread)).toBe('Began at 2026-12-25T01:51:31.067067Z. Recorded, evaluation 2.');
  });

  it('says nothing of the evaluation below when there is none', async () => {
    const { el } = await latest(DOC.ATTEMPT_FAILED, NEVER_EVALUATED);
    expect(said(el)).not.toContain('What follows');
    expect(q(el, 'never-evaluated')).not.toBeNull();
  });

  it('tells no attempt from none in the part that was read', async () => {
    expect(text((await latest(DOC.NO_ATTEMPT)).el, 'no-attempt')).toBe('No attempt is on record. An evaluation recorded before attempts were kept has none.');
    TestBed.resetTestingModule();
    expect(text((await latest(DOC.NO_ATTEMPT_IN_THIS_PART)).el, 'no-attempt')).toBe('The latest part of the ledger holds no attempt. There may be older ones.');
  });

  it.each([
    ['cannot be read', { status: 503 }],
    ['has an unknown form', { attempts: 'x', next: null }],
    ['has more than was asked for', { ...DOC.ATTEMPTS_FIRST }],
  ])('says that it does not know when the answer %s, and still shows the evaluation', async (_, answer) => {
    const { el } = await latest(answer);
    expect(text(el, 'attempt-unknown')).toBe('How the latest attempt ended could not be read. It is not known whether an evaluation failed.');
    expect(panel(el)).toBeNull();
    expect(q(el, 'controls')).not.toBeNull();
  });

  it('a refusal is of the whole page', async () => {
    const { el } = await latest({ status: 403 });
    expect(text(el, 'api-error')).toContain('403');
    expect(q(el, 'controls')).toBeNull();
  });

  it('waits for the attempt and says so', async () => {
    const p = await open('/findings/evaluation');
    p.harness.detectChanges();
    expect(text(p.harness.routeNativeElement as HTMLElement, 'loading-attempt')).toBe('Loading the latest attempt…');
  });

  it('leads from the latest evaluation to its findings as they were recorded', async () => {
    const { el } = await latest(DOC.ATTEMPT_OUTCOME_NOT_RECORDED);
    expect(href(q(el, 'to-events'))).toBe('/findings/evaluations/4');
    expect(q(el, 'recorded-events')).toBeNull();
  });
});

describe('Attempts', () => {
  it('shows every attempt with how it ended, in the order of the core', async () => {
    const { el, request, http } = await attempts();
    http.verify();
    expect([request.method, request.params.get('limit'), request.params.has('cursor')]).toEqual(['GET', `${PAGE_SIZE}`, false]);
    const digest = (n: number) => DOC.ATTEMPTS.attempts[n].declarations!.digest;
    expect(rows(el, 'attempts').map(cells)).toEqual([
      ['2026-12-25T01:51:32.983831Z', 'Outcome not recorded It is still running, it was stopped, or it failed and that could not be written: the ledger cannot tell which.', 'Not recorded', 'Not recorded'],
      ['2026-12-25T01:51:31.832523Z', 'Failed: no evaluation was recorded The database did not answer, or refused a statement. database-error', '2026-12-25T01:51:31.976999Z', `Version 1 ${digest(1)}`],
      ['2026-12-25T01:51:31.593519Z', 'Refused: no evaluation was recorded No file of declarations was configured. declarations-file-not-configured', '2026-12-25T01:51:31.624977Z', 'Not recorded'],
      ['2026-12-25T01:51:31.405426Z', 'Refused: no evaluation was recorded The declarations and the configuration name different sources of the people. people-source-is-not-the-authoritative-source', '2026-12-25T01:51:31.450868Z', `Version 1 ${digest(3)}`],
      ['2026-12-25T01:51:31.067067Z', 'Recorded Evaluation 2', '2026-12-25T01:51:31.213339Z', `Version 1 ${digest(4)}`],
    ]);
    expect(rows(el, 'attempts').map((r) => r.querySelector('.tag')!.classList.contains('tag-candidate'))).toEqual([true, true, true, true, false]);
    expect(all(q(el, 'attempts') as HTMLElement, 'a').map(href)).toEqual(['/findings/evaluations/2']);
    expect(text(el, 'result-count')).toBe('5 attempts on page 1, the one that began last first.');
    expect(text(el, 'announcement')).toBe('Page 1: 5 attempts, 4 without a recorded evaluation');
    expect(q(el, 'next')).toBeNull();
  });

  it('says what leaves no attempt, where the discoveries are, and that what came before is not missing', async () => {
    const { el } = await attempts();
    expect(plain(el)).toContain('An evaluation that never started leaves no attempt here: the program that repeats it was stopped, its configuration did not let it start, or the database did not answer.');
    expect(all(el, 'a').map(href)).toContain('/sources');
    expect(text(el, 'the-end')).toBe('This is the beginning of the ledger. An evaluation recorded before attempts were kept, or whose start could not be written, is not here and is not missing: it is among the recorded evaluations.');
    expect(plain(el)).not.toMatch(/cycle/i);
  });

  it('goes on with the cursor of the core and comes back, and the focus goes to the results', async () => {
    const first = await attempts(DOC.ATTEMPTS_FIRST);
    expect(q(first.el, 'the-end')).toBeNull();
    const second = await press(first, 'next', ATTEMPTS_URL, DOC.ATTEMPTS_SECOND);
    expect(second.request.params.get('cursor')).toBe(DOC.ATTEMPTS_FIRST.next);
    expect(document.activeElement).toBe(q(second.el, 'results'));
    expect(text(second.el, 'result-count')).toContain('2 attempts on page 2');
    const back = await press(second, 'previous', ATTEMPTS_URL, DOC.ATTEMPTS_FIRST);
    expect(back.request.params.has('cursor')).toBe(false);
    expect((q(back.el, 'previous') as HTMLButtonElement).disabled).toBe(true);
  });

  it('a part of the ledger without attempts is not the end', async () => {
    const { el } = await attempts(DOC.NO_ATTEMPT_IN_THIS_PART);
    expect(text(el, 'empty-part')).toContain('There may be older ones');
    expect(text(el, 'announcement')).toBe('No attempt in this part of the ledger, there may be older ones');
    expect(q(el, 'no-attempts')).toBeNull();
    expect(q(el, 'the-end')).toBeNull();
    expect((q(el, 'next') as HTMLButtonElement).disabled).toBe(false);
  });

  it('no attempt at all is said, and so is the end after some pages', async () => {
    const { el } = await attempts(DOC.NO_ATTEMPT);
    expect(text(el, 'no-attempts')).toBe('No attempt is on record.');
    expect(text(el, 'announcement')).toBe('No attempt');
    expect(q(el, 'the-end')).not.toBeNull();
    TestBed.resetTestingModule();
    const end = await press(await attempts(DOC.NO_ATTEMPT_IN_THIS_PART), 'next', ATTEMPTS_URL, DOC.NO_ATTEMPT);
    expect(q(end.el, 'no-attempts')).toBeNull();
    expect(q(end.el, 'the-end')).not.toBeNull();
  });

  it('a listing that expired starts again from its first page', async () => {
    const expired = await press(await attempts(DOC.ATTEMPTS_FIRST), 'next', ATTEMPTS_URL, { status: 400 });
    expect(text(expired.el, 'listing-moved')).toContain('10 minutes from its first page');
    expect(q(expired.el, 'api-error')).toBeNull();
    const again = await press(expired, 'first-page', ATTEMPTS_URL, DOC.ATTEMPTS);
    expect(again.request.params.has('cursor')).toBe(false);
    expect(rows(again.el, 'attempts')).toHaveLength(5);
    TestBed.resetTestingModule();
    expect(q((await attempts({ status: 400 })).el, 'listing-moved'), 'without a cursor nothing expired').toBeNull();
  });

  it('a failure is not an empty list, and can be asked again', async () => {
    const failed = await attempts({ status: 503 });
    expect(text(failed.el, 'api-error')).toContain('503');
    expect(q(failed.el, 'no-attempts')).toBeNull();
    expect(text(failed.el, 'announcement')).toBe('');
    expect(rows((await press(failed, 'retry', ATTEMPTS_URL, DOC.ATTEMPTS)).el, 'attempts')).toHaveLength(5);
  });

  it('an attempt may be in an order of times that is not the one of the ledger, and end before it began', async () => {
    const { el } = await attempts(of(DOC.ATTEMPTS, (d) => {
      d.attempts.reverse();
      d.attempts[1].endedAt = '2020-01-01T00:00:00Z';
    }));
    expect(rows(el, 'attempts')).toHaveLength(5);
  });

  it('a state that the console does not know is not a success', async () => {
    const { el } = await attempts(one({ state: 'PAUSED', evaluation: null }));
    expect(cells(rows(el, 'attempts')[0])[1]).toBe('PAUSED This console does not know this state. Do not take it for a success.');
    expect(text(el, 'announcement')).toBe('Page 1: 1 attempt, 1 without a recorded evaluation');
  });

  const REFUSED: [string, unknown][] = [
    ['no list', { next: null }],
    ['a list that is not one', { attempts: {}, next: null }],
    ['no next', { attempts: [] }],
    ['an empty next', { attempts: [], next: '' }],
    ['a recorded one without its number', one({ evaluation: null })],
    ['a recorded one without its end', one({ endedAt: null })],
    ['a recorded one without its declarations', one({ declarations: null })],
    ['a recorded one with a reason', one({ reason: 'x' })],
    ['a refused one with a number', one({ state: 'REFUSED', reason: 'x' })],
    ['a failed one without a reason', one({ state: 'FAILED', evaluation: null })],
    ['a failed one without its end', one({ state: 'FAILED', evaluation: null, reason: 'x', endedAt: null })],
    ['an outcome not recorded with an end', one({ state: 'OUTCOME_NOT_RECORDED', evaluation: null, declarations: null })],
    ['an outcome not recorded with a number', one({ state: 'OUTCOME_NOT_RECORDED', endedAt: null, declarations: null })],
    ['an outcome not recorded with a reason', one({ state: 'OUTCOME_NOT_RECORDED', endedAt: null, declarations: null, evaluation: null, reason: 'x' })],
    ['an outcome not recorded with declarations', one({ state: 'OUTCOME_NOT_RECORDED', endedAt: null, evaluation: null })],
    ['a time that is not one', one({ startedAt: 'yesterday' })],
    ['an end that is not a time', one({ endedAt: 'yesterday' })],
    ['a number that is not one', one({ evaluation: 0 })],
    ['a version that is not a number', one({ declarations: { version: 'x' as unknown as number, digest: 'd' } })],
    ['no identifier', one({ id: '' })],
    ['the same attempt twice', { attempts: [DOC.ATTEMPTS.attempts[0], DOC.ATTEMPTS.attempts[0]], next: null }],
    ['more than was asked for', { attempts: Array.from({ length: PAGE_SIZE + 1 }, (_, i) => ({ ...DOC.ATTEMPTS.attempts[0], id: `${i}` })), next: null }],
    ['an attempt that is null', { attempts: [null], next: null }],
  ];
  it.each(REFUSED)('refuses an answer with %s', async (_, answer) => {
    const { el } = await attempts(answer);
    expect(text(el, 'malformed')).toContain(NOT_AN_EMPTY_LIST);
    expect(q(el, 'attempts')).toBeNull();
    expect(text(el, 'announcement')).toBe('');
  });
});

describe('Recorded evaluations', () => {
  it('shows each with what it could not judge, and which one was the latest', async () => {
    const { el, request } = await evaluations();
    expect([request.params.get('limit'), request.params.has('cursor')]).toEqual([`${PAGE_SIZE}`, false]);
    const said = (n: number) => cells(rows(el, 'evaluations')[n]);
    expect([0, 1, 2, 3].map((n) => said(n).slice(0, 3))).toEqual([
      ['4 Latest', '2026-12-25T01:51:32.737820Z', '8 open. 2 of 6 controls and 0 objects could not be evaluated: nothing is known about their compliance. Of these controls, 2 are switched off in the declarations.'],
      ['3', '2026-12-25T01:51:32.603351Z', '8 open. 1 of 6 controls and 1 object could not be evaluated: nothing is known about their compliance.'],
      ['2', '2026-12-25T01:51:31.105781Z', '9 open. Recorded by an older version: how much it could not judge is not known, and it cannot be opened.'],
      ['1', '2026-12-25T01:51:30.774692Z', '9 open. Each of the 6 controls could be evaluated, on every object.'],
    ]);
    expect(said(0)[3]).toBe(`Rules governance-rules/1it, version 7 ${DOC.EVALUATIONS.evaluations[0].declarations.digest}`);
    expect(rows(el, 'evaluations').map((r) => r.querySelector('td:nth-child(3) span')!.classList.contains('notice'))).toEqual([true, true, true, false]);
    expect(all(q(el, 'evaluations') as HTMLElement, 'a').map(href)).toEqual(['/findings/evaluations/4', '/findings/evaluations/3', '/findings/evaluations/1']);
    expect(text(el, 'result-count')).toBe('4 evaluations on page 1, newest first. When this page was read, the latest was 4.');
    expect(text(el, 'the-end')).toBe('There is no older one.');
    expect(plain(el)).toContain('One that was refused, or failed, recorded nothing of this kind');
  });

  it('goes on in the order of the numbers, and the latest can change in between', async () => {
    const first = await evaluations(DOC.EVALUATIONS_FIRST);
    expect(q(first.el, 'the-end')).toBeNull();
    const second = await press(first, 'next', EVALUATIONS_URL, { ...DOC.EVALUATIONS_SECOND, latestSequence: 9 });
    expect(second.request.params.get('cursor')).toBe(DOC.EVALUATIONS_FIRST.next);
    expect(text(second.el, 'result-count')).toContain('the latest was 9');
    expect(second.el.querySelector('[data-testid="evaluations"] .tag')).toBeNull();
    expect(document.activeElement).toBe(q(second.el, 'results'));
    const back = await press(second, 'previous', EVALUATIONS_URL, DOC.EVALUATIONS_FIRST);
    expect(q(back.el, 'evaluations')).not.toBeNull();
    const wrong = await press(back, 'next', EVALUATIONS_URL, of(DOC.EVALUATIONS_SECOND, (d) => (d.evaluations[0].sequence = 3)));
    expect(text(wrong.el, 'malformed'), 'a number of the page before').toContain(NOT_AN_EMPTY_LIST);
  });

  it('nothing evaluated is said, and is not a good sign', async () => {
    const { el } = await evaluations(DOC.NO_EVALUATION);
    expect(text(el, 'never-evaluated')).toContain('does not mean that there are no problems');
    expect(text(el, 'announcement')).toBe('Never evaluated');
    expect(q(el, 'the-end')).toBeNull();
  });

  it('a listing that expired, and a failure', async () => {
    const expired = await press(await evaluations(DOC.EVALUATIONS_FIRST), 'next', EVALUATIONS_URL, { status: 400 });
    expect(text(expired.el, 'listing-moved')).toContain('10 minutes from its first page');
    expect((await press(expired, 'first-page', EVALUATIONS_URL, DOC.EVALUATIONS)).request.params.has('cursor')).toBe(false);
    TestBed.resetTestingModule();
    const failed = await evaluations({ status: 503 });
    expect(text(failed.el, 'api-error')).toContain('503');
    expect(q((await press(failed, 'retry', EVALUATIONS_URL, DOC.EVALUATIONS)).el, 'evaluations')).not.toBeNull();
  });

  const changed = (change: (d: EvaluationPageDocument) => void) => of(DOC.EVALUATIONS, change);
  const REFUSED: [string, unknown][] = [
    ['no list', { latestSequence: null, next: null }],
    ['evaluations but no latest', changed((d) => (d.latestSequence = null))],
    ['nothing evaluated, but a next page', { ...DOC.NO_EVALUATION, next: 'n' }],
    ['a latest that says it is not', changed((d) => (d.evaluations[0].latest = false))],
    ['two that say they are the latest', changed((d) => (d.evaluations[1].latest = true))],
    ['one beyond the latest', changed((d) => (d.latestSequence = 3))],
    ['numbers in another order', changed((d) => d.evaluations.reverse())],
    ['the same number twice', changed((d) => (d.evaluations[2].sequence = 3))],
    ['a readable one without a count', changed((d) => (d.evaluations[0].controls = null))],
    ['counts of one that cannot be read', changed((d) => (d.evaluations[2].controls = 6))],
    ['a count that is not one', changed((d) => (d.evaluations[0].openFindings = -1))],
    ['a time that is not one', changed((d) => (d.evaluations[0].evaluatedAt = 'x'))],
    ['declarations without a name', changed((d) => (d.evaluations[0].declarations.id = ''))],
    ['an empty next', changed((d) => (d.next = ''))],
  ];
  it.each(REFUSED)('refuses an answer with %s', async (_, answer) => {
    const { el } = await evaluations(answer);
    expect(text(el, 'malformed')).toContain(NOT_AN_EMPTY_LIST);
    expect(q(el, 'evaluations')).toBeNull();
  });
});

describe('One evaluation of before', () => {
  it('says that it is not the latest, and that a source read again since then is normal', async () => {
    const { el, request, http } = await past(3, of(DOC.PAST_3, (d) => (d.evaluation.sourcesChangedSince = ['ad', 'k8s'])));
    http.verify();
    expect(request.params.get('limit')).toBe(`${PAGE_SIZE}`);
    expect(plain(el.querySelector('h2'))).toBe('Evaluation 3');
    expect(text(el, 'not-latest')).toBe('This is not the latest evaluation. It says what was found then, not what is true now. The latest was 4 when this page was read.');
    expect(text(el, 'changed-since')).toBe('Read or configured again since then, as is normal: ad, k8s.');
    expect(q(el, 'outdated')).toBeNull();
    expect(q(el, 'is-latest')).toBeNull();
    expect(q(el, 'latest-attempt')).toBeNull();
    expect(text(el, 'blind-spots')).toContain('1 of 6 controls and 1 object could not be evaluated');
    expect(rows(el, 'controls')).toHaveLength(6);
    expect(plain(el)).not.toMatch(/Loading|Latest evaluation of/);
  });

  it('does not say that of the latest one, which can still be out of date', async () => {
    const { el } = await past(4, of(DOC.PAST_4_LATEST, (d) => (d.evaluation.sourcesChangedSince = ['ad'])));
    expect(q(el, 'not-latest')).toBeNull();
    expect(text(el, 'is-latest')).toBe('When this page was read, this was the latest evaluation.');
    expect(text(el, 'outdated')).toContain('Changed since: ad.');
    expect(q(el, 'changed-since')).toBeNull();
  });

  it('shows what it said of each finding: what was wrong, why one could not be verified, why one was closed', async () => {
    const { el } = await past(3, DOC.PAST_3);
    const said = rows(el, 'recorded-events').map(cells);
    expect(said).toHaveLength(10);
    expect(said[0][2]).toContain('Observed as compliant');
    expect(said[0][2]).toContain('account-disabled');
    expect(said[1][2]).toMatch(/^Unchanged/);
    expect(said[8][2]).toContain('not-in-complete-reading');
    expect(said[9][2]).toMatch(/^New/);
    expect(said[6][1]).toContain('a/rb-role');
    expect(text(el, 'events-shown')).toBe('1 to 10 of 10. A link opens the finding as it is today.');
    expect(href(rows(el, 'recorded-events')[0].querySelector('a'))).toBe(`/findings/detail?id=${encodeURIComponent(DOC.PAST_3.events[0].finding).replace('%3A', ':')}`);
    TestBed.resetTestingModule();
    const last = rows((await past(4, DOC.PAST_4_LATEST)).el, 'recorded-events').map(cells);
    expect(last.some((r) => r[2].includes('rule-disabled') && !r[2].includes('Unchanged'))).toBe(true);
  });

  it('an approval that was withdrawn is not called an object that may still exist', async () => {
    const closed = (type: string) => of(DOC.PAST_3, (d) => (d.events[8].object.type = type));
    const said = async (type: string) => cells(rows((await past(3, closed(type))).el, 'recorded-events')[8])[2];
    expect(await said('governance.approved-role-binding')).toContain('No longer approved');
    TestBed.resetTestingModule();
    expect(await said('governance.approved-cluster-role-binding')).toContain('No longer approved');
    TestBed.resetTestingModule();
    expect(await said('k8s.role-binding')).toContain('may still exist');
  });

  it('shows the reservations of that time, and nothing where there were none', async () => {
    const { el } = await past(3, DOC.PAST_3);
    const said = rows(el, 'recorded-events').map((r) => cells(r)[2]);
    DOC.PAST_3.events.forEach((e, i) => {
      expect(said[i].includes('Reservations:'), `${i}`).toBe((e.qualifications ?? []).length > 0);
      (e.qualifications ?? []).forEach((r) => expect(said[i]).toContain(r.code));
    });
    expect(said.some((t) => t.includes('Reservations:'))).toBe(true);
  });

  it('shows an exception as it was recorded', async () => {
    const { el } = await past(3, of(DOC.PAST_3, (d) => (d.events[1].exception = { reason: 'agreed', approvedBy: 'the owner', expiresAt: '2026-01-01T00:00:00Z' })));
    expect(plain(rows(el, 'recorded-events')[1])).toContain('agreed');
    expect(plain(rows(el, 'recorded-events')[1])).toContain('2026-01-01T00:00:00Z');
  });

  it('reads its findings page after page, and knows if one is missing', async () => {
    const first = await past(3, DOC.PAST_3_FIRST);
    expect(text(first.el, 'events-shown')).toContain('1 to 5 of 10');
    const url = `${EVALUATIONS_URL}/3`;
    const second = await press(first, 'next', url, DOC.PAST_3_SECOND);
    expect(second.request.params.get('cursor')).toBe(DOC.PAST_3_FIRST.next);
    expect(text(second.el, 'events-shown')).toContain('6 to 10 of 10');
    expect(document.activeElement, 'not above the controls').toBe(q(second.el, 'events-section'));
    expect((q(second.el, 'next') as HTMLButtonElement).disabled).toBe(true);
    const back = await press(second, 'previous', url, DOC.PAST_3_FIRST);
    const short = await press(back, 'next', url, of(DOC.PAST_3_SECOND, (d) => d.events.pop()));
    expect(text(short.el, 'malformed')).toContain('Conclude nothing from it');
  });

  it('counts what came on every page before', async () => {
    const part = (from: number, to: number, next: string | null) => of(DOC.PAST_3, (d) => {
      d.events = d.events.slice(from, to);
      d.next = next;
    });
    const url = `${EVALUATIONS_URL}/3`;
    let p = await press(await past(3, part(0, 4, 'a')), 'next', url, part(4, 7, 'b'));
    p = await press(p, 'next', url, part(7, 10, null));
    expect(p.request.params.get('cursor')).toBe('b');
    expect(text(p.el, 'events-shown')).toContain('8 to 10 of 10');
  });

  it('keeps the focus on the whole answer while it waits and when it fails, and leaves it where the reader moved it', async () => {
    const url = `${EVALUATIONS_URL}/3`;
    const first = await past(3, DOC.PAST_3_FIRST);
    expect(document.activeElement, 'nobody asked for the findings').not.toBe(q(first.el, 'events-section'));
    click(first.el, 'next');
    TestBed.tick();
    expect(document.activeElement).toBe(q(first.el, 'results'));
    const failed = await answered(first, url, { status: 503 });
    expect(document.activeElement).toBe(q(failed.el, 'results'));
    const again = await press(failed, 'retry', url, DOC.PAST_3_SECOND);
    expect(document.activeElement).toBe(q(again.el, 'events-section'));
    click(again.el, 'previous');
    TestBed.tick();
    const elsewhere = again.el.querySelector('nav a') as HTMLElement;
    elsewhere.focus();
    await answered(again, url, DOC.PAST_3_FIRST);
    expect(document.activeElement).toBe(elsewhere);
  });

  it('names the group of a member, so that two findings of one member are not the same row', async () => {
    const [member, one, two] = [{ source: 'ad', type: 'ad.user', nativeId: 'u-member' }, ...['g-one', 'g-two'].map((nativeId) => ({ source: 'ad', type: 'ad.group', nativeId }))];
    const { detail: _, qualifications: __, ...bare } = DOC.PAST_3.events[1];
    const g04 = { ...bare, rule: 'G04', object: member };
    const { el } = await past(3, of(DOC.PAST_3, (d) => {
      d.events[1] = { ...g04, detail: { kind: 'member-not-admitted', group: one }, qualifications: [] };
      d.events[2] = { ...g04, detail: { kind: 'member-not-admitted', group: two }, qualifications: [] };
      d.events[3] = { ...g04, change: 'CLOSED_COMPLIANT', reasons: [], evidence: [{ ...bare.evidence[0], role: 'member', object: member }, { ...bare.evidence[0], role: 'group', object: two }] };
      d.events[4] = { ...g04, change: 'CLOSED_ABSENT', reasons: [], evidence: [{ ...bare.evidence[0], role: 'last-seen', object: member }] };
      d.events[5] = { ...g04, change: 'CLOSED_ABSENT', reasons: [], evidence: [{ ...bare.evidence[0], role: 'last-seen', object: one }] };
      d.events[6] = { ...g04, change: 'NOT_VERIFIABLE', reasons: [], evidence: [] };
    }));
    const objects = rows(el, 'recorded-events').map((r) => cells(r)[1]);
    expect(objects.slice(1, 7).map((o) => o.replace(/^.*u-member ?|(?<=ad\.group) ?/g, ''))).toEqual(['in ad / ad.groupg-one', 'in ad / ad.groupg-two', 'in ad / ad.groupg-two', 'What was recorded does not name the group.', 'in ad / ad.groupg-one', 'What was recorded does not name the group.']);
    expect(objects[7]).not.toContain('group');
  });

  it('names the pair of groups of a person (G07), and says when the record does not', async () => {
    const { detail: _, qualifications: __, ...bare } = DOC.PAST_3.events[1];
    const g07 = { ...bare, rule: 'G07', object: { source: 'hr', type: 'hr.employee', nativeId: 'E3' } };
    const { el } = await past(3, of(DOC.PAST_3, (d) => {
      d.events[1] = { ...g07, detail: { kind: 'incompatible-membership', policy: 'pay-and-approve' }, qualifications: [] };
      d.events[2] = { ...g07, detail: { kind: 'incompatible-membership', policy: 'code-and-release' }, qualifications: [] };
      d.events[3] = { ...g07, change: 'CLOSED_ABSENT', reasons: [] };
    }));
    const objects = rows(el, 'recorded-events').map((r) => cells(r)[1]);
    expect(objects[1]).toContain('for the pair of groups pay-and-approve');
    expect(objects[2]).toContain('for the pair of groups code-and-release');
    expect(objects[3]).toContain('What was recorded does not name the pair of groups.');
    expect(cells(rows(el, 'recorded-events')[3])[2]).toContain('No longer judged');
  });

  it('counts what was closed without the reason, which depends on the rule', async () => {
    const { el } = await past(3, DOC.PAST_3);
    expect(text(el, 'basis')).toContain('Closed: no longer the case: 1');
    expect(text(el, 'basis')).toContain('Closed: no longer judged: 1');
    expect(text(el, 'basis')).not.toMatch(/may still exist|Observed as compliant/);
  });

  it('starts from the first page when another evaluation is opened from this one', async () => {
    const second = await press(await past(3, DOC.PAST_3_FIRST), 'next', `${EVALUATIONS_URL}/3`, DOC.PAST_3_SECOND);
    await second.harness.navigateByUrl('/findings/evaluations/1');
    TestBed.tick();
    const other = await answered(second, `${EVALUATIONS_URL}/1`, DOC.PAST_1);
    expect(other.request.params.has('cursor')).toBe(false);
    expect(text(other.el, 'events-shown')).toContain('1 to 9 of 9');
  });

  it('a listing that expired starts again', async () => {
    const url = `${EVALUATIONS_URL}/3`;
    const expired = await press(await past(3, DOC.PAST_3_FIRST), 'next', url, { status: 400 });
    expect(text(expired.el, 'listing-moved')).toContain('10 minutes from their first page');
    const again = await press(expired, 'first-page', url, DOC.PAST_3);
    expect(again.request.params.has('cursor')).toBe(false);
    expect(rows(again.el, 'recorded-events')).toHaveLength(10);
  });

  it('one with no finding says so, beside what it could not judge', async () => {
    const { el } = await past(3, of(DOC.PAST_3, (d) => {
      d.events = [];
      d.evaluation.events = 0;
    }));
    expect(text(el, 'no-events')).toBe('No finding was open before this evaluation, and it opened none. What it could not judge is above.');
    expect(q(el, 'blind-spots')).not.toBeNull();
  });

  it('a number that nobody recorded, and one of an older version', async () => {
    const { el } = await past(7, { status: 404 });
    expect(text(el, 'api-error')).toContain('No evaluation has this number (404)');
    expect(text(el, 'api-error')).toContain('refused, or failed, has no number');
    TestBed.resetTestingModule();
    const older = await past(2, { status: 422 });
    expect(text(older.el, 'api-error')).toContain('Recorded by an older version (422)');
    expect(text(older.el, 'api-error')).toContain('cannot be shown whole');
  });

  it.each(['0', '01', '-1', '1.0', '1e3', 'x', '9007199254740993', '%20'])('asks nothing for the address %s', async (number) => {
    const p = await open(`/findings/evaluations/${number}`);
    const el = await settle(p.harness);
    p.http.verify();
    expect(text(el, 'invalid-number')).toContain('Nothing was asked');
  });

  it('waits without the words of the latest one', async () => {
    const p = await open('/findings/evaluations/3');
    p.harness.detectChanges();
    const el = p.harness.routeNativeElement as HTMLElement;
    expect(text(el, 'loading')).toBe('Loading the evaluation…');
    expect(TestBed.inject(Router).routerState.snapshot.root.firstChild!.title).toBe('Evaluation · IDENTIVYR');
  });

  const changed = (change: (d: PastEvaluationDocument) => void) => of(DOC.PAST_3, change);
  const REFUSED: [string, unknown][] = [
    ['another evaluation', DOC.PAST_1],
    ['no evaluation', NEVER_EVALUATED],
    ['a latest that is lower', changed((d) => (d.evaluation.latestSequence = 2))],
    ['a mark that contradicts its number', changed((d) => (d.evaluation.latest = true))],
    ['fewer findings than it counts', changed((d) => d.events.pop())],
    ['more findings than it counts', changed((d) => (d.evaluation.events = 9))],
    ['a next page after the last finding', changed((d) => (d.next = 'n'))],
    ['a finding without its change', changed((d) => (d.events[0].change = ''))],
    ['a finding without its object', changed((d) => (d.events[0].object.nativeId = ''))],
    ['something wrong without its reservations', changed((d) => delete d.events[1].qualifications)],
    ['reservations of an unknown form', changed((d) => (d.events[1].qualifications = [{ detail: 'x' } as never]))],
    ['reservations without what was wrong', changed((d) => (d.events[0].qualifications = []))],
    ['reasons that are not a list', changed((d) => (d.events[0].reasons = 'x' as never))],
    ['a detail of an unknown form', changed((d) => (d.events[1].detail = { kind: 3 } as never))],
    ['a member without its group', changed((d) => (d.events[1].detail = { kind: 'member-not-admitted' }))],
    ['a pair of groups without its name', changed((d) => (d.events[1].detail = { kind: 'incompatible-membership' }))],
    ['a group of an unknown form', changed((d) => (d.events[1].detail = { kind: 'member-not-admitted', group: { source: 'ad' } as never }))],
    ['evidence of an unknown form', changed((d) => (d.events[1].evidence = [{ role: 'group' } as never]))],
    ['an exception without its end', changed((d) => (d.events[1].exception = { reason: 'r', approvedBy: 'a' } as never))],
    ['controls that are not a list', { ...DOC.PAST_3, controls: null }],
  ];
  it.each(REFUSED)('refuses an answer with %s', async (_, answer) => {
    const { el } = await past(3, answer);
    expect(text(el, 'malformed')).toContain('Conclude nothing from it');
    expect(q(el, 'controls')).toBeNull();
  });
});

describe('The three views of the evaluations', () => {
  it('are links, and the current one says so to a screen reader', async () => {
    const views = (el: HTMLElement) => all(el, 'nav[aria-label="Evaluations"] a').map((a) => [plain(a), href(a), a.getAttribute('aria-current')]);
    const expected = (current: number) =>
      [['Latest evaluation', '/findings/evaluation'], ['Every attempt', '/findings/attempts'], ['Recorded evaluations', '/findings/evaluations']].map((v, i) => [...v, i === current ? 'page' : null]);
    const pages: [() => Promise<{ el: HTMLElement }>, number][] = [[() => latest(DOC.NO_ATTEMPT), 0], [() => attempts(), 1], [() => evaluations(), 2], [() => past(3, DOC.PAST_3), -1]];
    for (const [page, current] of pages) {
      expect(views((await page()).el), `${current}`).toEqual(expected(current));
      TestBed.resetTestingModule();
    }
  });
});

describe('What the console takes for an answer', () => {
  it('is what the core answered, whole', () => {
    for (const d of [DOC.ATTEMPTS, DOC.ATTEMPTS_FIRST, DOC.ATTEMPTS_SECOND, DOC.ATTEMPT_RECORDED, DOC.ATTEMPT_REFUSED, DOC.ATTEMPT_FAILED, DOC.ATTEMPT_WITHOUT_DECLARATIONS, DOC.ATTEMPT_OUTCOME_NOT_RECORDED, DOC.NO_ATTEMPT, DOC.NO_ATTEMPT_IN_THIS_PART]) {
      expect(violations(d, ATTEMPT_PAGE)).toEqual([]);
      expect(isAttemptPage(d)).toBe(true);
    }
    for (const d of [DOC.EVALUATIONS, DOC.EVALUATIONS_FIRST, DOC.EVALUATIONS_SECOND, DOC.NO_EVALUATION]) {
      expect(violations(d, EVALUATION_PAGE)).toEqual([]);
      expect(isEvaluationPage(d)).toBe(true);
    }
    const past: [PastEvaluationDocument, number, number][] = [[DOC.PAST_1, 1, 0], [DOC.PAST_3, 3, 0], [DOC.PAST_3_FIRST, 3, 0], [DOC.PAST_3_SECOND, 3, 5], [DOC.PAST_4_LATEST, 4, 0]];
    for (const [d, number, before] of past) {
      expect(violations(d, PAST_EVALUATION)).toEqual([]);
      expect(isPastEvaluationDocument(d, number, before)).toBe(true);
    }
    expect(violations({ ...DOC.ATTEMPTS, more: 1 }, ATTEMPT_PAGE)).not.toEqual([]);
    expect(violations(of(DOC.PAST_3, (d) => delete d.events[0].reasons), PAST_EVALUATION)).not.toEqual([]);
  });

  it('reads the number of an evaluation only as the core writes it', () => {
    expect(['1', '12', '9007199254740991'].map(evaluationNumber)).toEqual([1, 12, Number.MAX_SAFE_INTEGER]);
    expect([undefined, '', '0', '9007199254740992', ' 1', '1 '].map(evaluationNumber)).toEqual(Array(6).fill(null));
  });

  it('explains every reason that the core writes, and leaves an unknown one as it is', () => {
    for (const code of ['another-evaluation-is-running', 'clock-is-behind-the-last-evaluation', 'last-evaluation-was-altered', 'bound:max-sources', 'configuration:rule-source']) {
      expect(attemptReason(code), code).not.toBeNull();
    }
    expect(['something-new', 'constructor', 'toString'].map(attemptReason)).toEqual([null, null, null]);
  });
});

describe('A character that reverses the text', () => {
  const sweep = async <T>(document: T, page: (d: T) => Promise<{ el: HTMLElement }>) => {
    const raw: string[] = [];
    const variants = overridden(document);
    expect(variants.length).toBeGreaterThan(0);
    for (const [place, variant] of variants) {
      if (carriesOverride((await page(variant)).el)) raw.push(place);
      TestBed.resetTestingModule();
    }
    expect(raw).toEqual([]);
  };
  it('is never written as it is among the attempts', () => sweep(DOC.ATTEMPTS, attempts), 60_000);
  it('is never written as it is beside the latest evaluation', () => sweep(DOC.ATTEMPT_FAILED, (d) => latest(d)), 60_000);
  it('is never written as it is among the evaluations', () => sweep(DOC.EVALUATIONS, evaluations), 60_000);
  it('is never written as it is in an evaluation of before', () => sweep({ ...DOC.PAST_3 }, (d) => past(3, d)), 60_000);
});
