/* The audit page (UIR-013), with answers of the real ledger API, through the router, interceptor and HTTP testing backend. */
import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import * as DOC from '../../testing/audit-documents';
import { AUDIT_PAGE, LEDGER_VERIFICATION, violations } from '../../testing/contract-schema';
import { all, carriesOverride, open, overridden, q, rows, settle } from '../../testing/page-harness';
import { AUDIT_EVENTS_URL, LEDGER_VERIFICATION_URL, readCheckpoint } from './audit-api';
import { actorText, chainVerdict, findingText, outcomeText } from './audit-text';
import { LedgerVerification } from './audit.models';

const text = (el: HTMLElement, id: string) => (q(el, id)?.textContent ?? '').replace(/\s+/g, ' ').trim();
const click = (el: HTMLElement, id: string) => (q(el, id) as HTMLElement).click();
const type = (el: HTMLElement, id: string, value: string) => ((q(el, id) as HTMLInputElement).value = value);
const HASH = 'ab'.repeat(32);

async function show(url = '/audit', body: unknown = DOC.EVENTS) {
  const p = await open(url);
  p.http.expectOne((r) => r.url === AUDIT_EVENTS_URL).flush(body as object);
  return { ...p, el: await settle(p.harness) };
}

async function verified(report: unknown, sequence = '', hash = '') {
  const p = await show();
  type(p.el, 'checkpoint-number', sequence);
  type(p.el, 'checkpoint-hash', hash);
  click(p.el, 'verify');
  TestBed.tick();
  const { request, flush } = (() => {
    const r = p.http.expectOne((x) => x.url === LEDGER_VERIFICATION_URL);
    return { request: r.request, flush: (b: object) => r.flush(b) };
  })();
  flush(report as object);
  return { ...p, request, el: await settle(p.harness) };
}

describe('Audit events', () => {
  it('fit the contract', () => {
    for (const page of [DOC.EVENTS, DOC.END]) expect(violations(page, AUDIT_PAGE)).toEqual([]);
    for (const v of [DOC.VERIFIED, DOC.MATCHED, DOC.REWRITTEN, DOC.BEYOND]) expect(violations(v, LEDGER_VERIFICATION)).toEqual([]);
  });

  it('lists who did what, on what and with which outcome, and every field of the record', async () => {
    const { el, http } = await show();
    expect(rows(el, 'audit-events')).toHaveLength(DOC.EVENTS.events.length);
    DOC.EVENTS.events.forEach((e, i) => {
      const row = rows(el, 'audit-events')[i].textContent!;
      for (const value of [`${e.sequence}`, e.occurredAt, e.eventType, e.actorId, e.targetId!, e.payload, e.correlationId, e.hash, e.prevHash, e.eventId]) {
        expect(row).toContain(value);
      }
    });
    const denied = DOC.EVENTS.events.findIndex((e) => e.outcome === 'DENIED');
    expect(rows(el, 'audit-events')[denied].textContent).toContain('Refused');
    expect(text(el, 'event-count')).toContain('no later one when this was read');
    http.expectNone(() => true); // no refresh and no verification by itself
  });

  it('asks for the page in the address, and links the next one', async () => {
    const p = await open('/audit?after=120');
    const r = p.http.expectOne((x) => x.url === AUDIT_EVENTS_URL);
    expect(r.request.params.toString()).toBe('after=120&limit=50');
    const events = Array.from({ length: 50 }, (_, i) => ({ ...DOC.EVENTS.events[0], sequence: 121 + 2 * i }));
    r.flush({ events, nextAfter: 219 });
    const el = await settle(p.harness);
    expect(text(el, 'event-count')).not.toContain('no later one');
    click(el, 'next');
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/audit?after=219'));
  });

  const E = DOC.EVENTS.events;
  it.each([
    'eventId', 'eventType', 'occurredAt', 'actorType', 'actorId', 'correlationId', 'sourceComponent', 'sourceChannel', 'outcome', 'payload', 'prevHash',
    'hash', 'sequence', 'schemaVersion', 'hashVersion', 'recordClass', 'targetType', 'targetId', 'relatedEventIds',
  ])('does not show events of which one has no %s', async (field) => {
    const { el } = await show('/audit', { events: [E[0], { ...E[1], [field]: undefined }], nextAfter: E[1].sequence });
    expect(q(el, 'unknown-events')).not.toBeNull();
    expect(q(el, 'audit-events')).toBeNull();
  });

  it('does not say "done" of a comparison that had nothing to compare', async () => {
    const event = { ...E[0], eventType: 'ledger.compared', outcome: 'SUCCESS', payload: '{"events":9,"positions":0,"result":"NOTHING_TO_COMPARE"}' };
    const { el } = await show('/audit', { events: [event], nextAfter: event.sequence });
    expect(rows(el, 'audit-events')[0].querySelectorAll('td')[3].textContent).toBe('Nothing to compare');
  });

  it('says what the list does not hold, with events and without, and where a correction is shown', async () => {
    for (const [url, body] of [['/audit', DOC.EVENTS], ['/audit?after=100000', DOC.END]] as const) {
      const { el } = await show(url, body);
      expect(text(el, 'not-listed')).toBe(
        'This is not everything that was done. Approvals are in the ledger of the approval authority, which shows them on its own pages, and deletions on a target in the one of the executor, which no page shows. ' +
          'The core also keeps the progress and the verification of a correction, and the evaluations of the rules, as evidence and not as audit events: a search shows them, if you choose them. ' +
          'To see how a correction ended, open Corrections.',
      );
      expect(q(el, 'to-corrections')?.getAttribute('href')).toBe('/corrections');
      TestBed.resetTestingModule();
    }
  });

  it.each(['go', 'verify'])('does not load the page again when the form of "%s" is sent', async (button) => {
    const { el, http } = await show();
    const event = new Event('submit', { cancelable: true, bubbles: true });
    q(el, button)!.closest('form')!.dispatchEvent(event);
    expect(event.defaultPrevented).toBe(true);
    TestBed.tick();
    http.match(() => true);
  });

  it('starts again from the oldest, by the link and by an empty position, and shows the position in the field', async () => {
    for (const how of ['oldest', 'go']) {
      const { el } = await show('/audit?after=100000', DOC.END);
      expect((q(el, 'after') as HTMLInputElement).value).toBe('100000');
      if (how === 'go') type(el, 'after', ' ');
      click(el, how);
      await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/audit'));
      TestBed.resetTestingModule();
    }
  });

  it.each<[string, string, unknown]>([
    ['a number no number holds exactly', '/audit', { events: [{ ...E[0], sequence: 2 ** 53 }], nextAfter: 2 ** 53 }],
    ['a record that is no audit event', '/audit', { events: [{ ...E[0], recordClass: 'EVIDENCE' }], nextAfter: E[0].sequence }],
    ['events from before the position', `/audit?after=${E[0].sequence}`, DOC.EVENTS],
    ['events in another order', '/audit', { events: [E[1], E[0]], nextAfter: E[0].sequence }],
    ['the same event twice', '/audit', { events: [E[0], E[0]], nextAfter: E[0].sequence }],
    ['a next position that is not the last event', '/audit', { ...DOC.EVENTS, nextAfter: DOC.EVENTS.nextAfter + 1 }],
    ['no event, but another position', '/audit?after=5', { events: [], nextAfter: 9 }],
    ['more events than asked for', '/audit', { events: Array.from({ length: 51 }, (_, i) => ({ ...E[0], sequence: i + 1 })), nextAfter: 51 }],
    ['an event without its hash', '/audit', { ...DOC.EVENTS, events: [{ ...E[0], hash: undefined }, ...E.slice(1)] }],
    ['a number between two', '/audit', { events: [E[0], { ...E[0], sequence: E[0].sequence + 0.5 }, { ...E[0], sequence: E[0].sequence + 1 }], nextAfter: E[0].sequence + 1 }],
    ['an event without its number', '/audit', { events: [{ ...E[0], sequence: '1' }], nextAfter: 1 }],
    ['an event with an odd target', '/audit', { events: [{ ...E[0], targetId: 7 }], nextAfter: E[0].sequence }],
    ['an event without related ones', '/audit', { events: [{ ...E[0], relatedEventIds: null }], nextAfter: E[0].sequence }],
    ['a malformed related event', '/audit', { events: [{ ...E[0], relatedEventIds: [1] }], nextAfter: E[0].sequence }],
    ['a malformed kind of target', '/audit', { events: [{ ...E[0], targetType: 7 }], nextAfter: E[0].sequence }],
  ])('does not show as the page asked for an answer with %s', async (_, url, answer) => {
    const { el } = await show(url, answer);
    expect(q(el, 'unknown-events')).not.toBeNull();
    expect(q(el, 'audit-events')).toBeNull();
    expect(q(el, 'no-events')).toBeNull();
    expect(text(el, 'announcement')).toBe('');
  });

  it('keeps the focus on what stays, and announces the events, when others are asked for', async () => {
    const { el, http, harness } = await show();
    document.body.appendChild(harness.fixture.nativeElement);
    expect(text(el, 'announcement')).toBe(`${E.length} events, from number ${E[0].sequence}`);
    (q(el, 'next') as HTMLElement).focus();
    click(el, 'next');
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe(`/audit?after=${DOC.EVENTS.nextAfter}`));
    TestBed.tick();
    const request = http.expectOne((r) => r.url === AUDIT_EVENTS_URL);
    harness.detectChanges();
    expect(text(el, 'announcement')).toBe('Loading the events');
    request.flush(null, { status: 503, statusText: 'x' });
    await settle(harness);
    expect(document.activeElement?.id).toBe('events-heading');
    (q(el, 'retry') as HTMLElement).focus();
    click(el, 'retry');
    TestBed.tick();
    http.expectOne((r) => r.url === AUDIT_EVENTS_URL).flush({ events: [], nextAfter: DOC.EVENTS.nextAfter });
    await settle(harness);
    expect(document.activeElement?.id).toBe('events-heading');
    expect(text(el, 'announcement')).toBe('No later event');
    (q(el, 'oldest') as HTMLElement).focus();
    click(el, 'oldest');
    expect(document.activeElement?.id).toBe('events-heading');
  });

  it('says that there is none after a number, and that reading was recorded', async () => {
    const { el } = await show('/audit?after=100000', DOC.END);
    expect(text(el, 'no-events')).toContain('No audit event after number 100000 when this was read. Reading it has recorded one.');
  });

  it.each(['-1', '1e3', 'x', '99999999999999999', '9007199254740993'])('reads nothing at the position %s', async (after) => {
    const p = await open(`/audit?after=${after}`);
    p.http.expectNone(() => true);
    expect(q(await settle(p.harness), 'invalid-after')).not.toBeNull();
  });

  it('goes to a typed position', async () => {
    const { el } = await show();
    type(el, 'after', ' 7 ');
    click(el, 'go');
    await vi.waitFor(() => expect(TestBed.inject(Router).url).toBe('/audit?after=7'));
  });

  it('does not take an unknown answer for an empty ledger', async () => {
    const { el } = await show('/audit', { nextAfter: 0 });
    expect(text(el, 'unknown-events')).toContain('This is not an empty list');
    expect(q(el, 'no-events')).toBeNull();
  });

  it.each([[503, 'unavailable'], [401, 'unauthenticated'], [403, 'forbidden']])('shows %i as its own state', async (status, problem) => {
    const p = await open('/audit');
    p.http.expectOne((r) => r.url === AUDIT_EVENTS_URL).flush(null, { status, statusText: 'x' });
    const el = await settle(p.harness);
    expect(all(el, '[data-testid="api-error"]').map((e) => e.getAttribute('data-problem'))).toEqual([problem]);
    if (status === 503) {
      expect(text(el, 'api-error')).toMatch(
        /^The ledger cannot be read now \(503\) ?The ledger is not available, or this reading could not be recorded in it\. Nothing was concluded\./,
      );
    }
    expect(q(el, 'audit-events')).toBeNull();
  });

  it('keeps hostile text as text and unknown words as they are', async () => {
    const hostile = '<img src=x onerror=alert(1)>\u202Egnp';
    const e = { ...DOC.EVENTS.events[0], eventType: hostile, actorId: hostile, targetId: hostile, payload: hostile, correlationId: hostile, outcome: 'constructor', targetType: null };
    const { el } = await show('/audit', { events: [e, { ...e, sequence: e.sequence + 1, targetType: hostile }], nextAfter: e.sequence + 1 });
    expect(el.querySelector('img')).toBeNull();
    expect(el.textContent).not.toContain('\u202E');
    expect(rows(el, 'audit-events')[0].textContent).toContain('constructor');
    expect(rows(el, 'audit-events')[0].textContent).toContain('Not recorded');
    expect(rows(el, 'audit-events')[1].textContent).toContain('‹U+202E›');
  });
});

describe('Integrity of the chain', () => {
  it('is intact only against itself without a checkpoint, and never says that the events are true', async () => {
    const { el, request } = await verified(DOC.VERIFIED);
    expect(request.params.keys()).toEqual([]);
    expect(q(el, 'chain')?.getAttribute('data-tone')).toBe('confirmed');
    expect(q(el, 'chain')?.className).toBe('verdict verdict-confirmed');
    expect(text(el, 'chain-title')).toBe('The chain is intact, compared only with itself');
    expect(text(el, 'chain')).toContain('does not mean that what the events say is true');
    expect(text(el, 'chain')).toContain(DOC.VERIFIED.verifiedAt);
    DOC.VERIFIED.limitations.forEach((l) => expect(text(el, 'limitations')).toContain(l));
    expect(text(el, 'position')).toContain(DOC.VERIFIED.lastHash!);
  });

  it('compares with a checkpoint', async () => {
    const { el, request } = await verified(DOC.MATCHED, ' 8 ', DOC.VERIFIED.lastHash!);
    expect(request.params.toString()).toBe(`checkpointSequence=8&checkpointHash=${DOC.VERIFIED.lastHash}`);
    expect(text(el, 'chain-title')).toBe('The chain is intact and contains event 8 of your checkpoint');
  });

  it.each([[DOC.REWRITTEN, 'the ledger was rewritten', '8'], [DOC.BEYOND, 'newest events were deleted', '99999']])('tells a failure and where', async (report, words, n) => {
    const { el } = await verified(report, n, HASH);
    expect(q(el, 'chain')?.getAttribute('data-tone')).toBe('denied');
    expect(q(el, 'chain')?.className).toBe('verdict verdict-denied');
    expect(text(el, 'problems')).toContain(words);
    expect(text(el, 'problems')).toContain(`Event ${n}`);
    expect(text(el, 'chain')).toContain('compare the position you typed');
    expect(q(el, 'position')).toBeNull(); // nothing to write down from a broken chain
    expect(q(el, 'more-problems')).toBeNull();
  });

  it('says how many problems are not listed', async () => {
    const { el } = await verified({ ...DOC.REWRITTEN, totalFindings: 340 }, '8', HASH);
    expect(text(el, 'more-problems')).toBe('340 problems in all. Only the first 1 are listed.');
  });

  it.each<[string, Partial<LedgerVerification>, boolean]>([
    ['with a problem it does not count', { findings: DOC.REWRITTEN.findings }, false],
    ['with a problem', { findings: DOC.REWRITTEN.findings, totalFindings: 1 }, false], ['with uncounted problems', { totalFindings: 1 }, false],
    ['with another end', { headSequence: 99 }, false], ['with another hash at the end', { headHash: HASH }, false],
    ['with fewer events than numbers', { eventCount: DOC.VERIFIED.eventCount - 1 }, false], ['of an unknown status', { status: 'OK' }, false],
    ['failed without a problem', { status: 'FAILED' }, false], ['without the checkpoint that was asked', {}, true],
    ['with a checkpoint nobody asked', { checkpoint: 'MATCHED' }, false],
  ])('does not call intact an answer %s', (_, change, asked) => {
    expect(chainVerdict({ ...DOC.VERIFIED, ...change }, asked ? { sequence: 8, hash: HASH } : null).tone).toBe('unrecognised');
  });

  it('does not call matched a checkpoint that the chain cannot contain', () => {
    const { lastSequence, lastHash } = DOC.MATCHED;
    const tone = (sequence: number, hash: string) => chainVerdict(DOC.MATCHED, { sequence, hash }).tone;
    expect(tone(lastSequence, lastHash!)).toBe('confirmed');
    expect(tone(lastSequence - 1, HASH)).toBe('confirmed'); // the page does not have the hashes of the others
    expect(tone(lastSequence, HASH)).toBe('unrecognised');
    expect(tone(lastSequence + 1, HASH)).toBe('unrecognised');
  });

  it.each([['8', ''], ['', HASH], ['0', HASH], ['8', HASH.toUpperCase()], ['8', `${HASH}a`], ['x', HASH], ['8', 'ab']])('asks nothing with the checkpoint "%s" "%s"', async (n, hash) => {
    expect(readCheckpoint(n, hash)).toBe('invalid');
    const { el, http, harness } = await show();
    type(el, 'checkpoint-number', n);
    type(el, 'checkpoint-hash', hash);
    click(el, 'verify');
    await settle(harness);
    http.expectNone(() => true);
    expect(text(el, 'checkpoint-problem')).toContain('Nothing was asked');
    for (const id of ['checkpoint-number', 'checkpoint-hash']) expect(q(el, id)?.getAttribute('aria-describedby')).toBe('checkpoint-problem');
    type(el, 'checkpoint-number', ' 8 ');
    type(el, 'checkpoint-hash', ` ${DOC.VERIFIED.lastHash} `);
    click(el, 'verify');
    TestBed.tick();
    const request = http.expectOne((r) => r.url === LEDGER_VERIFICATION_URL);
    expect(request.request.params.toString()).toBe(`checkpointSequence=8&checkpointHash=${DOC.VERIFIED.lastHash}`);
    request.flush(DOC.MATCHED);
    await settle(harness);
    expect(q(el, 'chain')).not.toBeNull();
    expect(q(el, 'checkpoint-problem')).toBeNull();
    for (const id of ['checkpoint-number', 'checkpoint-hash']) expect(q(el, id)?.hasAttribute('aria-describedby')).toBe(false);
  });

  it('withdraws an earlier result when a checkpoint is malformed or the answer is unknown', async () => {
    const { el, harness } = await verified(DOC.VERIFIED);
    type(el, 'checkpoint-number', '8');
    click(el, 'verify');
    await settle(harness);
    expect(q(el, 'chain')).toBeNull();
    TestBed.resetTestingModule();
    for (const report of [{ status: 'VERIFIED' }, { ...DOC.VERIFIED, limitations: undefined }]) {
      const other = (await verified(report)).el;
      expect(q(other, 'chain')).toBeNull();
      expect(q(other, 'unknown-report')).not.toBeNull();
      TestBed.resetTestingModule();
    }
  });

  it.each<[string, Record<string, unknown>]>([
    ['no status', { status: undefined }], ['no word on the checkpoint', { checkpoint: null }], ['no time', { verifiedAt: undefined }],
    ['no number of events', { eventCount: '8' }], ['no last number', { lastSequence: undefined }], ['no recorded end', { headSequence: 1.5 }],
    ['no number of problems', { totalFindings: null }], ['a malformed last hash', { lastHash: 7 }], ['no hash of the end', { headHash: undefined }],
    ['no list of problems', { findings: undefined }], ['a malformed problem', { findings: ['x'] }],
    ['a problem without its number', { findings: [{ kind: 'x', detail: 'x' }] }], ['a problem of no kind', { findings: [{ sequence: 1, detail: 'x' }] }],
    ['a problem without its detail', { findings: [{ sequence: 1, kind: 'x' }] }], ['malformed limits', { limitations: [1] }],
  ])('concludes nothing from an answer with %s', async (_, change) => {
    const { el } = await verified({ ...DOC.VERIFIED, ...change });
    expect(q(el, 'chain')).toBeNull();
    expect(text(el, 'unknown-report')).toBe('Unexpected responseThe core answered in a form this console does not know. Conclude nothing from it.');
  });

  it('says that limits are missing, and offers no position without its hash', async () => {
    const { el } = await verified({ ...DOC.VERIFIED, limitations: [], lastHash: null, headHash: 'x' });
    expect(text(el, 'limitations')).toBe('The core reported no limits, although every check has some.');
    expect(q(el, 'position')).toBeNull();
  });

  it('gives the number of the latest events, and runs again when asked again', async () => {
    const { el, http, harness } = await verified({ ...DOC.VERIFIED, eventCount: 300, lastSequence: 300, headSequence: 300 });
    expect((q(el, 'latest') as HTMLAnchorElement).getAttribute('href')).toBe('/audit?after=250');
    document.body.appendChild(harness.fixture.nativeElement);
    click(el, 'latest');
    expect(document.activeElement?.id).toBe('events-heading');
    click(el, 'verify');
    TestBed.tick();
    http.expectOne((r) => r.url === LEDGER_VERIFICATION_URL);
    TestBed.resetTestingModule();
    // The last event that is there, and neither how many there are nor the end that was recorded.
    const broken = (await verified({ ...DOC.REWRITTEN, eventCount: 280, lastSequence: 300, headSequence: 290 }, '8', HASH)).el;
    expect(text(broken, 'latest')).toBe('The latest, up to event 300');
    TestBed.resetTestingModule();
    const small = (await verified(DOC.VERIFIED)).el;
    expect((q(small, 'latest') as HTMLAnchorElement).getAttribute('href')).toBe('/audit?after=0');
    TestBed.resetTestingModule();
    expect(text((await show()).el, 'latest-unknown')).toContain('verify the chain');
  });

  it('withdraws events and result when the session is refused, and shows it once', async () => {
    const { el, http, harness } = await show();
    click(el, 'verify');
    TestBed.tick();
    http.expectOne((r) => r.url === LEDGER_VERIFICATION_URL).flush(null, { status: 401, statusText: 'x' });
    await settle(harness);
    expect(q(el, 'audit-events')).toBeNull();
    expect(text(el, 'announcement')).toBe('');
    expect(all(el, '[data-testid="api-error"]')).toHaveLength(1);
  });

  it('keeps the events when only the verification fails', async () => {
    const { el, http, harness } = await show();
    click(el, 'verify');
    TestBed.tick();
    http.expectOne((r) => r.url === LEDGER_VERIFICATION_URL).flush(null, { status: 503, statusText: 'x' });
    await settle(harness);
    expect(q(el, 'audit-events')).not.toBeNull();
    expect(q(el, 'chain')).toBeNull();
    expect(q(el, 'api-error')?.getAttribute('data-problem')).toBe('unavailable');
  });
});

describe('The whole text, so that nothing can go missing unnoticed', () => {
  const words = (el: Element | null) => (el?.textContent ?? '').replace(/\s+/g, ' ').trim();
  const facts = (el: Element | null) => all(el as HTMLElement, 'dt').map((dt) => [words(dt), words(dt.nextElementSibling)]);
  const E = DOC.EVENTS.events;

  it('of an event', async () => {
    const e = { ...DOC.EVENTS.events[0], relatedEventIds: ['r-1', 'r-2'], actorType: 'HUMAN', targetType: 'ledger', targetId: 't-1', outcome: 'FAILURE' };
    const { el } = await show('/audit', { events: [e], nextAfter: e.sequence });
    const row = rows(el, 'audit-events')[0];
    expect([0, 1, 3, 4, 5].map((i) => words(row.children[i]))).toEqual([`${e.sequence}`, e.occurredAt, 'Did not complete', `Person${e.actorId}`, 'ledgert-1']);
    expect(words(row.querySelector('bdi'))).toBe(e.eventType);
    expect(words(row.querySelector('summary'))).toBe(`Details of event ${e.sequence}`);
    expect(facts(row)).toEqual([
      ['Content', words({ textContent: e.payload } as Element)], ['Correlation', e.correlationId], ['Recorded by', `${e.sourceComponent}, ${e.sourceChannel}`],
      ['Event', e.eventId], ['Related event', 'r-1'], ['Related event', 'r-2'], ['Versions', `record ${e.schemaVersion}, hash ${e.hashVersion}`], ['Hash', e.hash], ['Hash before it', e.prevHash],
    ]);
    expect(text(el, 'event-count')).toContain('1 events, oldest first');
    expect(text(el, 'next')).toBe(`Events after ${e.sequence}`);
  });

  it('of a verification', async () => {
    const { el } = await verified(DOC.VERIFIED);
    const { eventCount, lastSequence, lastHash, verifiedAt } = DOC.VERIFIED;
    expect(text(el, 'chain')).toMatch(/^✓The chain is intact/);
    expect(text(el, 'chain')).toContain(`Verified at ${verifiedAt}, ${eventCount} events. Later events are not covered.`);
    expect(facts(q(el, 'position'))).toEqual([['Event number', `${lastSequence}`], ['Its hash', lastHash]]);
    expect(text(el, 'latest')).toBe(`The latest, up to event ${lastSequence}`);
    TestBed.resetTestingModule();
    const failed = (await verified(DOC.REWRITTEN, '8', HASH)).el;
    expect(text(failed, 'problems')).toBe(
      'Event 8: The event is not the one in the checkpoint: the ledger was rewritten. CHECKPOINT_MISMATCH event hash differs from the checkpoint');
  });

  it('of what the page says before anything is asked', async () => {
    const { el } = await show();
    const paragraphs = all(el, 'p').map(words);
    for (const sentence of [
      'The administrative actions that the core recorded, by whom and with which outcome. Every page you open here, and every verification, is recorded as an event too. Nothing refreshes by itself.',
      'The core recomputes the whole chain. A position you wrote down earlier, outside the database, makes the check stronger: without it, a ledger that was rewritten or cut from its end can look intact.',
      `${E.length} events, oldest first. Numbers can skip: other records share them. There was no later one when this was read.`,
      'From the oldest · The core lists the oldest first. To go to the latest, verify the chain: that gives their number.',
    ]) {
      expect(paragraphs).toContain(sentence);
    }
    expect(all(el, '[data-testid="audit-events"] th').map(words)).toEqual(['Number', 'Time (UTC)', 'Action', 'Outcome', 'By', 'On']);
    expect(all(el, 'label').map(words)).toEqual([
      'Event number (optional)', 'Its hash (optional)', 'Records Audit eventsEvidence: corrections and evaluations', 'Action',
      'Outcome AnyDone, or step recorded (SUCCESS)Refused (DENIED)Did not complete (FAILURE)', 'By: identifier', 'On: kind', 'On: identifier', 'Correlation', 'From (UTC)',
      'Before (UTC)', 'After event number (optional)', 'Source', 'Type, such as ad.user', 'Identifier in the source',
      'Or a person: identifier, idv-identity:v1:…', 'After event number',
    ]);
  });

  it('of each verdict', async () => {
    expect(chainVerdict(DOC.VERIFIED, null)).toEqual({
      tone: 'confirmed', symbol: '✓', title: 'The chain is intact, compared only with itself',
      explanation:
        'No recorded event was found changed, moved or missing. This does not mean that what the events say is true, or that every action was recorded: a compromised core can record false events in an intact chain.',
    });
    const failed = {
      tone: 'denied', symbol: '✕', title: 'The chain is not intact, or it is not the one of your checkpoint',
      explanation: 'Do not rely on the events until the cause is known. Keep a copy of the database before anything is repaired.',
    };
    expect(chainVerdict(DOC.REWRITTEN, null)).toEqual({ ...failed, title: 'The chain is not intact' });
    expect(chainVerdict(DOC.REWRITTEN, { sequence: 8, hash: HASH })).toEqual({
      ...failed, explanation: `First compare the position you typed with your note. ${failed.explanation}`,
    });
    expect(chainVerdict({ ...DOC.VERIFIED, totalFindings: 3 }, null)).toEqual({
      tone: 'unrecognised', symbol: '!', title: 'Answer not recognised',
      explanation: 'The core reported status VERIFIED, checkpoint NOT_PROVIDED and 3 problems. These do not fit together or with the question: conclude nothing from it.',
    });
    const { el } = await verified({ ...DOC.VERIFIED, totalFindings: 3 });
    expect(q(el, 'chain')?.getAttribute('data-tone')).toBe('unrecognised');
    expect(q(el, 'position')).toBeNull();
  });

  it('of each word of the ledger, and none for a word it does not know', () => {
    expect(['SUCCESS', 'DENIED', 'FAILURE', 'NEW'].map((o) => outcomeText(o))).toEqual(['Done', 'Refused', 'Did not complete', 'NEW']);
    expect([outcomeText('FAILURE', 'ledger.compared'), outcomeText('FAILURE', 'idp.events_collected')]).toEqual(['Differs from what the authority keeps', 'Collected, some may be missing']);
    expect([outcomeText('SUCCESS', 'ledger.compared'), outcomeText('FAILURE', 'toString')]).toEqual(['Done', 'Did not complete']);
    const compared = (result: string) => `{"events":9,"positions":0,"result":"${result}"}`;
    expect(['NOTHING_TO_COMPARE', 'EQUAL'].map((r) => outcomeText('SUCCESS', 'ledger.compared', compared(r)))).toEqual(['Nothing to compare', 'Done']);
    expect(outcomeText('SUCCESS', 'admin.session.read', compared('NOTHING_TO_COMPARE'))).toBe('Done');
    expect(['HUMAN', 'NON_HUMAN', 'SYSTEM', 'NEW'].map(actorText)).toEqual(['Person', 'Workload', 'IDENTIVYR itself', 'NEW']);
    expect(
      Object.fromEntries(
        ['HASH_MISMATCH', 'BROKEN_LINK', 'SEQUENCE_GAP', 'UNSUPPORTED_HASH_VERSION', 'HEAD_MISMATCH', 'CHECKPOINT_MISMATCH', 'CHECKPOINT_BEYOND_HEAD', 'CHECKPOINT_NOT_FOUND', 'MALFORMED_RECORD', 'NEW'].map((k) => [k, findingText(k)]),
      ),
    ).toEqual({
      HASH_MISMATCH: 'The content of the event was changed',
      BROKEN_LINK: 'The event does not follow the one before it',
      SEQUENCE_GAP: 'Events are missing before this number',
      UNSUPPORTED_HASH_VERSION: 'The event uses a hash this core cannot check',
      HEAD_MISMATCH: 'The recorded end of the ledger is not its last event: events were added or deleted at the end',
      CHECKPOINT_MISMATCH: 'The event is not the one in the checkpoint: the ledger was rewritten',
      CHECKPOINT_BEYOND_HEAD: 'The ledger ends before the checkpoint: its newest events were deleted',
      CHECKPOINT_NOT_FOUND: 'No event has the number of the checkpoint',
      MALFORMED_RECORD: 'The event cannot be read completely',
      NEW: 'NEW',
    });
  });

  it('while it verifies, and the focus after a failure of it', async () => {
    const { el, http, harness } = await show();
    document.body.appendChild(harness.fixture.nativeElement);
    click(el, 'verify');
    TestBed.tick();
    harness.detectChanges();
    expect(text(el, 'verifying')).toBe('Verifying the chain…');
    expect(words(el.querySelector('[aria-labelledby="chain-heading"] [role="status"]'))).toBe('Verifying the chain');
    http.expectOne((r) => r.url === LEDGER_VERIFICATION_URL).flush(null, { status: 503, statusText: 'x' });
    await settle(harness);
    expect(text(el, 'api-error')).toContain('The ledger is not available');
    (q(el, 'retry') as HTMLElement).focus();
    click(el, 'retry');
    TestBed.tick();
    http.expectOne((r) => r.url === LEDGER_VERIFICATION_URL).flush(DOC.VERIFIED);
    await settle(harness);
    expect(document.activeElement?.id).toBe('chain-heading');
    expect(q(el, 'chain')).not.toBeNull();
  });
});

describe('A character that reverses the text', () => {
  it('is never written as it is in the events', async () => {
    const document = DOC.EVENTS;
    const raw: string[] = [];
    for (const [place, variant] of overridden(document)) {
      const el = (await show('/audit', variant)).el;
      if (carriesOverride(el)) raw.push(place);
      TestBed.resetTestingModule();
    }
    expect(raw).toEqual([]);
  }, 60_000);

  it.each([DOC.VERIFIED, DOC.REWRITTEN])('is never written as it is in a verification (%#)', async (document) => {
    const raw: string[] = [];
    for (const [place, variant] of overridden(document)) {
      const el = (await verified(variant)).el;
      if (carriesOverride(el)) raw.push(place);
      TestBed.resetTestingModule();
    }
    expect(raw).toEqual([]);
  }, 60_000);
});
