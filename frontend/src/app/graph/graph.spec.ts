import { Location } from '@angular/common';
import { HttpTestingController, TestRequest } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { all, carriesOverride, open, overridden, q, settle } from '../../testing/page-harness';
import {
  ANN, GROUP, IDENTITY, OTHER_IDENTITY, World, answer, identityAnswer, members, principalAnswer, refOf, typeRead, user,
} from '../../testing/graph-documents';
import { ALICE_AD, ID_ALICE, identityDetail, principalDetail } from '../../testing/identity-fixtures';
import { NEIGHBOURS, violations } from '../../testing/contract-schema';
import * as RECORDED from '../../testing/graph-recorded-documents';
import { PrincipalRef } from '../identity/identity.models';
import { MAX_ADDRESS, addressLength, isIdentityAnswer, isNeighboursDocument, isPrincipalAnswer, parseStep, stepKey, stepsOf } from './graph-api';
import { BOX, layout, linesText } from './graph-layout';
import { GraphStore } from './graph-store';
import { KNOWN_TYPES, groupText, kindText, kindWord } from './graph-text';
import { Numbers, buildView } from './graph-view';
import { NeighboursDocument, Step } from './graph.models';

interface Page {
  harness: RouterTestingHarness;
  http: HttpTestingController;
  world: World;
  el: HTMLElement;
  asked: string[];
}

const address = (key: string, ...opened: string[]) => {
  const ref = refOf(key);
  return `/graph?${new URLSearchParams([['source', ref.source], ['type', ref.type], ['nativeId', ref.nativeId], ...opened.map((o) => ['open', o])]).toString().replace(/\+/g, '%20')}`;
};
const objectStep = (key: string): string => stepKey({ kind: 'object', ref: refOf(key) });
const groupStep = (key: string, direction: 'in' | 'out', relationshipType: string): string =>
  stepKey({ kind: 'group', ref: refOf(key), group: { direction, relationshipType } });

/** Answers what the page asks, one request at a time, until it asks nothing more. */
async function serve(p: Page, change: (r: TestRequest, doc: NeighboursDocument | null) => unknown = (_, doc) => doc): Promise<void> {
  for (let round = 0; round < 40; round++) {
    p.el = await settle(p.harness);
    const waiting = p.http.match((r) => r.url.includes('/projection/sources/'));
    expect(waiting.length).toBeLessThan(2);
    if (waiting.length === 0) {
      return;
    }
    const r = waiting[0];
    p.asked.push(`${r.request.url.split('/').at(-2)}?${r.request.params.toString()}`);
    const doc = change(r, answer(p.world, new URLSearchParams(r.request.params.toString())));
    if (doc === null) r.flush(null, { status: 404, statusText: 'Not found' });
    else if (doc !== undefined) r.flush(doc as object);
  }
  throw new Error('the page never stops asking');
}

async function start(world: World, url = address(GROUP)): Promise<Page> {
  const { harness, http } = await open(url);
  const p: Page = { harness, http, world, el: await settle(harness), asked: [] };
  await serve(p);
  return p;
}
const click = async (p: Page, el: Element | null | undefined) => {
  if (!el) throw new Error('nothing to click');
  (el as HTMLElement).dispatchEvent(new MouseEvent('click', { bubbles: true }));
  await serve(p);
};
const text = (el: Element | null | undefined) => (el?.textContent ?? '').replace(/\s+/g, ' ').trim();
const sections = (p: Page) => all(p.el, '[data-testid="section"]') as HTMLElement[];
const section = (p: Page, key: string) => {
  const ref = refOf(key);
  return sections(p).find((s) => s.querySelector(`[data-focus="section:${ref.source}/${ref.type}/${ref.nativeId}"]`)) as HTMLElement;
};
const item = (p: Page, id: string) => all(p.el, '[data-testid="item"]').find((i) => text(i.querySelector('.ref-id')) === id) as HTMLElement;
const items = (el: Element) => [...el.querySelectorAll('[data-testid="item"]')];
const here = () => TestBed.inject(Router).url;
const opened = () => TestBed.inject(Router).parseUrl(here()).queryParamMap.getAll('open');
const status = (p: Page) => text(q(p.el, 'status'));
const focused = () => document.activeElement as HTMLElement;

const SMALL: World = {
  source: 'corp-ad',
  relations: [
    { type: 'ad.member-of', from: ANN, to: GROUP },
    { type: 'ad.member-of', from: 'ad.group g-in', to: GROUP, applicability: 'UNCERTAIN' },
    { type: 'ad.member-of', from: GROUP, to: 'ad.group g-out' },
    { type: 'ad.member-of', from: ANN, to: 'ad.group g-out', applicability: 'NOT_OBSERVED_IN_COMPLETE_RUN' },
  ],
};

describe('GraphAddress', () => {
  const start: Step = { kind: 'object', ref: refOf(GROUP) };

  it('writes each step and reads it back, also with a slash and a tilde in the identifier', () => {
    const steps: Step[] = [
      { kind: 'object', ref: { source: 's', type: 'k8s.role', nativeId: 'a/b/~/c' } },
      { kind: 'group', ref: { source: 's', type: 'k8s.role', nativeId: '/' }, group: { direction: 'in', relationshipType: 'x.y' } },
      { kind: 'identity', id: IDENTITY },
    ];
    for (const step of steps) {
      expect(parseStep(stepKey(step))).toEqual(step);
    }
  });

  it.each(['', 'a/b', 'corp-ad/ad.group/~/~/', 'corp-ad/ad.group/up/ad.member-of/x', 'corp-ad/ad.group/self/ad.member-of/x', 'corp-ad/ad.group/~/ad.member-of/x', 'corp-ad/ad.group/in/~/x',
    'Corp/ad.group/~/~/x', '~identity/other', `corp-ad/ad.group/~/~/${'x'.repeat(257)}`])('refuses the step %s', (value) => {
    expect(parseStep(value)).toBeNull();
    expect(stepsOf(start, [value])).toBeNull();
  });

  it('refuses a step twice, a group of what was not opened before, and more than twelve openings', () => {
    const one = objectStep(ANN);
    expect(stepsOf(start, [one])).toHaveLength(2);
    expect(stepsOf(start, [one, one])).toBeNull();
    expect(stepsOf(start, [stepKey(start)])).toBeNull();
    expect(stepsOf(start, [groupStep(ANN, 'out', 'ad.member-of')])).toBeNull();
    expect(stepsOf(start, [one, groupStep(ANN, 'out', 'ad.member-of')])).toHaveLength(3);
    const many = (n: number) => Array.from({ length: n }, (_, i) => objectStep(user(i + 1)));
    expect(stepsOf(start, many(12))).toHaveLength(13);
    expect(stepsOf(start, many(13))).toBeNull();
  });

  it('refuses an address that is too long', () => {
    const long = (n: number) => Array.from({ length: n }, (_, i) => objectStep(`ad.user ${String(i).padStart(2, '0')}${'x'.repeat(250)}`));
    const fits = stepsOf(start, long(12))!;
    expect(addressLength(fits)).toBeLessThan(MAX_ADDRESS);
    const wide = Array.from({ length: 12 }, (_, i) => objectStep(`ad.user ${i}${'é'.repeat(200)}`));
    expect(stepsOf(start, wide)).toBeNull();
  });
});

describe('GraphPage', () => {
  it('says that a path is not an access, and where to start, and asks nothing', async () => {
    const p = await start(SMALL, '/graph');
    expect(text(q(p.el, 'not-an-access'))).toContain('A path here is not an access.');
    expect(q(p.el, 'no-start')).not.toBeNull();
    expect(q(p.el, 'status')).toBeNull();
    expect(p.asked).toEqual([]);
  });

  it.each([
    '/graph?source=corp-ad', '/graph?identity=x', `/graph?identity=${IDENTITY}&source=corp-ad`, '/graph?source=corp-ad&source=b&type=ad.user&nativeId=x',
    `${address(GROUP)}&open=x`, `/graph?open=${encodeURIComponent(objectStep(ANN))}`,
  ])('refuses the address %s without asking', async (url) => {
    const p = await start(SMALL, url);
    expect(q(p.el, 'invalid-address')).not.toBeNull();
    expect(q(p.el, 'no-start')).toBeNull();
    expect(p.asked).toEqual([]);
  });

  it('lists a few relations at once, by group, with their certainty and age in words', async () => {
    const p = await start(SMALL);
    expect(p.asked).toEqual(['corp-ad?type=ad.group&nativeId=g-big&limit=20']);
    expect(all(p.el, 'h5').map(text)).toEqual(['Groups it is a direct member of: 1', 'Direct members: 2']);
    expect(all(p.el, '[data-testid="item"] .ref-id').map(text)).toEqual(['g-out', 'u-001', 'g-in']);
    expect(text(item(p, 'u-001').querySelector('[data-testid="certainty"]'))).toBe('Contemporary');
    expect(text(item(p, 'u-001').querySelector('[data-testid="age"]'))).toBe('Seen 2 h 5 min before this reading');
    expect(text(item(p, 'u-001').querySelector('[data-testid="kind"]'))).toBe('AD user account');
    expect(text(item(p, 'g-in').querySelector('[data-testid="certainty"]'))).toBe('Uncertain');
    expect(text(item(p, 'g-in').querySelector('[data-testid="relation-finding"]'))).toBe('entry partial');
    expect(text(item(p, 'g-in').querySelector('[data-testid="age"]'))).toBe('Seen 2 h 5 min before this reading (stale)');
    expect(status(p)).toBe('4 of 60 objects shown. Objects: 4 added.');
    expect(q(p.el, 'open-group')).toBeNull();
    expect(text(q(p.el, 'section-heading'))).toBe('1 AD group g-big');
    expect(p.el.textContent).toContain('Read at 2026-12-27T09:00:00Z');
    expect(q(p.el, 'close')).toBeNull();
  });

  it('opens an object, keeps it in the address, and goes back', async () => {
    const p = await start(SMALL);
    await click(p, item(p, 'u-001').querySelector('[data-testid="open"]'));
    expect(p.asked).toHaveLength(2);
    expect(opened()).toEqual([objectStep(ANN)]);
    expect(sections(p)).toHaveLength(2);
    expect(text(focused())).toBe('3 AD user account u-001');
    expect(text(item(p, 'u-001').querySelector('[data-testid="go"]'))).toBe('Opened: go to its part 3');
    expect(item(p, 'u-001').querySelector('[data-testid="open"]')).toBeNull();
    const own = [...section(p, ANN).querySelectorAll('[data-testid="certainty"]')].map(text);
    expect(own).toContain('Not observed in a complete run (not proof of deletion)');
    expect(q(section(p, ANN), 'unlinked')).toBeNull();
    // The same objects from the other side: nothing is new.
    expect(status(p)).toBe('4 of 60 objects shown. No object added.');

    TestBed.inject(Router).setUpLocationChangeListener();
    TestBed.inject(Location).back();
    await vi.waitFor(() => expect(here()).toBe(address(GROUP)));
    await serve(p);
    expect(sections(p)).toHaveLength(1);
    expect(p.asked).toHaveLength(2);
    expect(focused()).toBe(p.el.querySelector('[data-focus="list"]'));
  });

  it('closes an object and puts the focus on its entry', async () => {
    const p = await start(SMALL, address(GROUP, objectStep(ANN)));
    expect(sections(p)).toHaveLength(2);
    await click(p, q(section(p, ANN), 'close'));
    expect(here()).toBe(address(GROUP));
    expect(sections(p)).toHaveLength(1);
    expect(focused()).toBe(item(p, 'u-001'));
    expect(p.asked).toHaveLength(2);
  });

  it('starts from another object, with numbers from the first', async () => {
    const p = await start(SMALL, address(GROUP, objectStep(ANN)));
    await click(p, q(section(p, ANN), 'start-from'));
    expect(here()).toBe(address(ANN));
    expect(text(q(p.el, 'section-heading'))).toBe('1 AD user account u-001');
    expect(focused()).toBe(p.el.querySelector('h2'));
  });

  it('gives no number twice while the page is open', async () => {
    const p = await start({ source: 'corp-ad', relations: [...members(3), { type: 'ad.member-of', from: user(3), to: 'ad.group z' }, { type: 'ad.member-of', from: user(1), to: 'ad.group y' }] });
    await click(p, item(p, 'u-003').querySelector('[data-testid="open"]'));
    expect(text(item(p, 'z').querySelector('[data-testid="number"]'))).toBe('5');
    await click(p, q(section(p, user(3)), 'close'));
    await click(p, item(p, 'u-001').querySelector('[data-testid="open"]'));
    expect(text(item(p, 'y').querySelector('[data-testid="number"]'))).toBe('6');
  });

  it('says of an opened object that nothing here leads to it, and asks for it all the same', async () => {
    const world = { ...SMALL, relations: [...SMALL.relations, { type: 'ad.member-of', from: 'ad.user far', to: 'ad.group elsewhere' }] };
    const p = await start(world, address(GROUP, objectStep('ad.user far')));
    expect(text(q(section(p, 'ad.user far'), 'unlinked'))).toBe('No relation shown here leads to this object.');
    expect(q(section(p, GROUP), 'unlinked')).toBeNull();
    expect(items(section(p, 'ad.user far'))).toHaveLength(1);
  });
});

describe('GraphLargeGroups', () => {
  const BIG: World = {
    source: 'corp-ad',
    relations: [...members(45).map((m, i) => (i < 3 ? { ...m, applicability: 'NOT_OBSERVED_IN_COMPLETE_RUN' as const } : m)), { type: 'ad.member-of', from: GROUP, to: 'ad.group top' }],
  };

  it('shows closed groups with their totals, and opens one, a page at a time, in place of the one before', async () => {
    const p = await start(BIG);
    expect(items(p.el)).toHaveLength(0);
    expect(all(p.el, 'h5').map(text)).toEqual(['Groups it is a direct member of: 1', 'Direct members: 45, of which 3 not observed in the latest complete reading']);
    expect(all(p.el, '[data-testid="open-group"]').map(text)).toEqual(['Show them: Groups it is a direct member of of 1', 'Show the first 20: Direct members of 1']);
    expect(status(p)).toContain('1 of 60');

    await click(p, all(p.el, '[data-testid="open-group"]')[1]);
    expect(p.asked[1]).toBe('corp-ad?type=ad.group&nativeId=g-big&direction=in&relationshipType=ad.member-of&limit=20');
    expect(items(p.el)).toHaveLength(20);
    expect(text(q(p.el, 'range'))).toBe('Shown 1 to 20 of 45');
    expect(q(p.el, 'first')).toBeNull();
    expect(q(p.el, 'not-in-address')).toBeNull();
    expect(focused().dataset['focus']).toBe('group:corp-ad/ad.group/g-big:in/ad.member-of');

    (q(p.el, 'next') as HTMLElement).focus();
    await click(p, q(p.el, 'next'));
    expect(p.asked[2]).toContain('&limit=20&cursor=after-20');
    expect(items(p.el)).toHaveLength(20);
    expect(item(p, 'u-001')).toBeUndefined();
    expect(text(item(p, 'u-021').querySelector('[data-testid="number"]'))).toBe('22');
    expect(q(p.el, 'not-in-address')).not.toBeNull();
    expect(status(p)).toBe('21 of 60 objects shown. Objects: 20 added, 20 removed.');
    expect(focused().dataset['focus']).toBe('group:corp-ad/ad.group/g-big:in/ad.member-of');
    await click(p, q(p.el, 'next'));
    expect(text(q(p.el, 'range'))).toBe('Shown 41 to 45 of 45');
    expect(q(p.el, 'next')).toBeNull();
    await click(p, q(p.el, 'first'));
    expect(text(q(p.el, 'range'))).toBe('Shown 1 to 20 of 45');
    expect(text(item(p, 'u-001').querySelector('[data-testid="number"]'))).toBe('2');

    await click(p, q(p.el, 'close-group'));
    expect(items(p.el)).toHaveLength(0);
    expect(focused().dataset['focus']).toBe('open-group:corp-ad/ad.group/g-big:in/ad.member-of');
    expect(here()).toBe(address(GROUP));
  });

  it('keeps an object that was opened from a page that is gone', async () => {
    const p = await start(BIG, address(GROUP, groupStep(GROUP, 'in', 'ad.member-of')));
    await click(p, item(p, 'u-005').querySelector('[data-testid="open"]'));
    await click(p, q(p.el, 'next'));
    expect(section(p, user(5))).toBeDefined();
    // Its own reading has the relation with the group.
    expect(q(section(p, user(5)), 'unlinked')).toBeNull();
  });

  it.each([400, 409])('begins again from the first page after a %d in the middle, and says so', async (code) => {
    const p = await start(BIG, address(GROUP, groupStep(GROUP, 'in', 'ad.member-of')));
    let refused = false;
    q(p.el, 'next')!.dispatchEvent(new MouseEvent('click'));
    await serve(p, (r, doc) => {
      if (!refused) {
        refused = true;
        r.flush(null, { status: code, statusText: 'x' });
        return undefined;
      }
      return doc;
    });
    expect(p.asked.at(-1)).not.toContain('cursor');
    expect(text(q(p.el, 'range'))).toBe('Shown 1 to 20 of 45');
    expect(q(p.el, 'restarted')).not.toBeNull();
    await click(p, q(p.el, 'next'));
    expect(q(p.el, 'restarted')).toBeNull();
  });

  it('chooses between list and groups by how many there are', async () => {
    const p = await start({ source: 'corp-ad', relations: members(20) });
    expect(items(p.el)).toHaveLength(20);
    expect(q(p.el, 'open-group')).toBeNull();
    p.world = { source: 'corp-ad', relations: members(21) };
    await click(p, q(p.el, 'again'));
    expect(items(p.el)).toHaveLength(0);
    expect(all(p.el, '[data-testid="open-group"]')).toHaveLength(1);
  });

  it('says which openings of the address were not made, and why', async () => {
    const p = await start(SMALL, address(GROUP, groupStep(GROUP, 'in', 'ad.member-of')));
    // The object lists all of its relations: nothing is missing.
    expect(q(p.el, 'not-redone')).toBeNull();
    expect(p.asked).toHaveLength(1);
    p.world = BIG;
    await click(p, q(p.el, 'again'));
    expect(q(p.el, 'not-redone')).toBeNull();
    expect(items(p.el)).toHaveLength(20);
    await p.harness.navigateByUrl(address(GROUP, groupStep(GROUP, 'in', 'ad.primary-group')));
    await serve(p);
    expect(text(q(p.el, 'not-redone'))).toContain('“Accounts that have it as their primary group” of 1 was not opened: the object no longer has such relations.');
  });
});

describe('GraphLimits', () => {
  // Three large groups around one object, each with members of its own.
  const groups = ['ad.group a', 'ad.group b', 'ad.group c', 'ad.group d'];
  const WIDE: World = {
    source: 'corp-ad',
    relations: groups.flatMap((g, i) => [
      { type: 'ad.member-of', from: g, to: GROUP },
      ...Array.from({ length: 30 }, (_, n) => ({ type: 'ad.member-of', from: `ad.user ${i}-${n}`, to: g })),
    ]),
  };
  const opened = (n: number) => groups.slice(0, n).flatMap((g) => [objectStep(g), groupStep(g, 'in', 'ad.member-of')]);

  it('never holds more than sixty objects: the last reading asks only for what fits, and then nothing', async () => {
    const p = await start(WIDE, address(GROUP, ...opened(3)));
    // 1 + 4 groups + 20 + 20 leaves 15.
    expect(p.asked.at(-1)).toContain('nativeId=c&direction=in&relationshipType=ad.member-of&limit=15');
    expect(status(p)).toContain('60 of 60');
    expect(all(p.el, '[data-testid="drawn-node"]')).toHaveLength(60);
    expect(all(p.el, '[data-testid="range"]').map(text).at(-1)).toBe('Shown 1 to 15 of 30');

    const before = p.asked.length;
    await click(p, item(p, 'd').querySelector('[data-testid="open"]'));
    expect(p.asked).toHaveLength(before);
    expect(status(p)).toBe('60 of 60 objects shown. Not opened: the view already holds 60 objects. Close something, or start from another object.');
    // Another page takes the place of this one.
    await click(p, all(p.el, '[data-testid="next"]').at(-1));
    expect(p.asked.at(-1)).toContain('limit=15&cursor=after-15');
    expect(status(p)).toContain('60 of 60');
    // A page before it takes its own places only.
    await click(p, all(p.el, '[data-testid="next"]')[0]);
    expect(p.asked.at(-1)).toContain('limit=20&cursor=after-20');
    expect(status(p)).toContain('50 of 60');
  });

  it('says what an address asks for and does not fit', async () => {
    const p = await start(WIDE, address(GROUP, ...opened(4)));
    expect(all(p.el, '[data-testid="drawn-node"]')).toHaveLength(60);
    expect(text(q(p.el, 'not-redone'))).toContain('5 was not opened: the view already holds 60 objects.');
    expect(q(section(p, 'ad.group d'), 'no-room')).not.toBeNull();
    // With a place again, what did not fit is asked for.
    await click(p, q(section(p, 'ad.group a'), 'close-group'));
    expect(q(p.el, 'not-redone')).toBeNull();
    expect(items(section(p, 'ad.group d')).length).toBeGreaterThan(0);
  });

  it('shows a short list in part when there is no place for the rest', async () => {
    const short = { ...WIDE, relations: [...WIDE.relations.filter((r) => r.to !== 'ad.group d'), ...Array.from({ length: 16 }, (_, n) => ({ type: 'ad.member-of', from: `ad.user d-${n}`, to: 'ad.group d' }))] };
    const p = await start(short, address(GROUP, ...opened(2), objectStep('ad.group c'), objectStep('ad.group d')));
    // 1 + 4 + 40 leaves 15: 15 of its 17 relations, two of which are with objects in the view.
    expect(p.asked.at(-1)).toContain('nativeId=d&limit=15');
    const own = section(p, 'ad.group d');
    expect(text(q(own, 'range'))).toBe('Shown 1 to 15 of 17: the view has no place for more');
    expect(q(own, 'open-group')).toBeNull();
    await click(p, q(own, 'next'));
    expect(text(q(section(p, 'ad.group d'), 'range'))).toBe('Shown 16 to 17 of 17: the view has no place for more');
    await click(p, q(section(p, 'ad.group d'), 'first'));
    expect(text(q(section(p, 'ad.group d'), 'range'))).toContain('Shown 1 to 15 of 17');
  });

  it('opens twelve times at most', async () => {
    const chain = Array.from({ length: 15 }, (_, i) => ({ type: 'ad.member-of', from: `ad.group ${i}`, to: `ad.group ${i + 1}` }));
    const p = await start({ source: 'corp-ad', relations: chain }, address('ad.group 0', ...Array.from({ length: 12 }, (_, i) => objectStep(`ad.group ${i + 1}`))));
    expect(sections(p)).toHaveLength(13);
    const before = p.asked.length;
    await click(p, item(p, '13').querySelector('[data-testid="open"]'));
    expect(status(p)).toContain('Not opened: 12 openings are the most that this page allows.');
    expect(p.asked).toHaveLength(before);
    expect(sections(p)).toHaveLength(13);
  });

  it('stops before the address is too long', async () => {
    const long = (i: number) => `ad.user ${i}${'é'.repeat(200)}`;
    const world = { source: 'corp-ad', relations: Array.from({ length: 5 }, (_, i) => ({ type: 'ad.member-of', from: long(i), to: GROUP })) };
    const p = await start(world, address(GROUP, objectStep(long(0)), objectStep(long(1)), objectStep(long(2))));
    await click(p, item(p, long(3).slice(8)).querySelector('[data-testid="open"]'));
    expect(status(p)).toContain('Not opened: the address of the page would become too long.');
    expect(sections(p)).toHaveLength(4);
  });
});

describe('GraphNothingThere', () => {
  const alone = (about: Partial<World>): World => ({ source: 'corp-ad', relations: [], types: [typeRead('ad.member-of'), typeRead('ad.primary-group')], ...about });

  it('says that nothing was observed only with the source and the types that were read whole', async () => {
    const p = await start(alone({}));
    expect(text(q(p.el, 'none'))).toBe('No relation observed in the parts of corp-ad that this core is configured to read, for these types: ad.member-of, ad.primary-group.');
    expect(text(q(p.el, 'types-whole'))).toBe('ad.member-of ad.primary-group');
    expect(text(q(p.el, 'types-partial'))).toBe('None');
    expect(text(q(p.el, 'scope'))).toBe('Whole means in the parts of the source that this core is configured to read. Of the others it knows nothing.');
    expect(text(q(p.el, 'reading'))).toContain('snapshot per database');
    for (const id of ['unknown', 'no-types', 'maybe-others', 'all-gone', 'source-reasons']) expect(q(p.el, id), id).toBeNull();
    expect(p.el.textContent!.toLowerCase()).not.toContain('isolated');
  });

  it('does not say it when a type was not read whole, and tells which and why', async () => {
    const p = await start(alone({ types: [typeRead('ad.member-of', 'entry-partial'), typeRead('ad.primary-group')] }));
    expect(q(p.el, 'none')).toBeNull();
    expect(text(q(p.el, 'unknown'))).toBe('No relation is known here in corp-ad, and it cannot be said that there is none.');
    expect(text(q(p.el, 'types-whole'))).toBe('ad.primary-group');
    expect(text(q(p.el, 'types-partial'))).toMatch(/^ad\.member-of .*entry partial.* \[1 part of the source, for example part-1\]$/);
  });

  it('does not say it for a reason of the whole source', async () => {
    const p = await start(alone({ reasons: ['source-not-configured'] }));
    expect(q(p.el, 'none')).toBeNull();
    expect(q(p.el, 'unknown')).not.toBeNull();
    expect(text(q(p.el, 'source-reasons'))).toBe('The source is no longer configured. (source not configured)');
  });

  it('does not say it when no type of relation is read', async () => {
    const p = await start(alone({ types: [] }));
    expect(q(p.el, 'none')).toBeNull();
    expect(q(p.el, 'unknown')).toBeNull();
    expect(text(q(p.el, 'no-types'))).toBe('No type of relation is read from corp-ad, so nothing is known here.');
  });

  it('says that others may be missing beside those that are there', async () => {
    const p = await start({ ...SMALL, types: [typeRead('ad.member-of', 'x')] });
    expect(q(p.el, 'maybe-others')).not.toBeNull();
    expect(q(p.el, 'all-gone')).toBeNull();
    p.world = SMALL;
    await click(p, q(p.el, 'again'));
    expect(q(p.el, 'maybe-others')).toBeNull();
  });

  it('says that none of the relations was seen again, which is no proof of deletion', async () => {
    const gone = members(2).map((r) => ({ ...r, applicability: 'NOT_OBSERVED_IN_COMPLETE_RUN' as const }));
    const p = await start({ source: 'corp-ad', relations: gone });
    expect(text(q(p.el, 'all-gone'))).toBe('2 relations, none seen by the latest complete reading. This is not proof that they were deleted.');
    p.world = { source: 'corp-ad', relations: [...gone, ...members(3).slice(2)] };
    await click(p, q(p.el, 'again'));
    expect(q(p.el, 'all-gone')).toBeNull();
    // One of its kinds of relation is gone, and the other is there.
    p.world = { source: 'corp-ad', relations: [...gone, { type: 'ad.member-of', from: GROUP, to: 'ad.group top' }] };
    await click(p, q(p.el, 'again'));
    expect(q(p.el, 'all-gone')).toBeNull();
  });

  it('says that an object is not known, which does not mean that it does not exist', async () => {
    const p = await start({ source: 'corp-ad', relations: [], unobserved: [GROUP] });
    expect(text(q(p.el, 'never-observed'))).toContain('This core has never observed this object in corp-ad, and no relation names it. It does not mean that it does not exist.');
    expect(q(p.el, 'api-error')).toBeNull();
  });

  it('tells an object that is only named from one that was observed', async () => {
    const world: World = { ...SMALL, unobserved: ['ad.group g-out'], applicability: { 'ad.group g-in': 'HISTORICAL_ONLY' } };
    const p = await start(world, address(GROUP, objectStep('ad.group g-out'), objectStep('ad.group g-in')));
    expect(text(item(p, 'g-out').querySelector('[data-testid="never"]'))).toBe('Named by a relation, never observed itself');
    expect(item(p, 'g-in').querySelector('[data-testid="never"]')).toBeNull();
    expect(text(item(p, 'g-in').querySelector('[data-testid="object-certainty"]'))).toBe('The object itself: Historical only');
    expect(item(p, 'u-001').querySelector('[data-testid="object-certainty"]')).toBeNull();
    expect(q(section(p, 'ad.group g-out'), 'own-never')).not.toBeNull();
    expect(q(section(p, 'ad.group g-out'), 'look-for')).toBeNull();
    expect(text(q(section(p, 'ad.group g-in'), 'own-certainty'))).toBe('The object itself: Historical only.');
    expect(q(section(p, GROUP), 'own-never')).toBeNull();
    expect(q(section(p, GROUP), 'own-certainty')).toBeNull();
  });
});

describe('GraphIdentity', () => {
  const PRINCIPAL = '/api/v1/admin/identity/principal';
  const DETAIL = '/api/v1/admin/identity/identity';
  async function look(association: Parameters<typeof principalAnswer>[1], p?: Page) {
    const page = p ?? (await start(SMALL, address(ANN)));
    q(page.el, 'look-for')!.dispatchEvent(new MouseEvent('click'));
    page.el = await settle(page.harness);
    const r = page.http.expectOne((x) => x.url === PRINCIPAL);
    expect(r.request.params.toString()).toBe('source=corp-ad&type=ad.user&nativeId=u-001');
    r.flush(principalAnswer(refOf(ANN), association));
    await serve(page);
    return page;
  }

  it('looks for the identity only when asked, shows it as derived, and keeps it out of the address', async () => {
    const p = await start(SMALL, address(ANN));
    p.http.expectNone(PRINCIPAL);
    await look({ identityId: IDENTITY }, p);
    expect(here()).toBe(address(ANN));
    expect(text(focused())).toBe('Its identity');
    expect(q(p.el, 'look-for')).toBeNull();
    const found = item(p, IDENTITY);
    expect(text(found.querySelector('[data-testid="kind"]'))).toBe('Organizational identity');
    expect(text(found.querySelector('[data-testid="derived"]'))).toBe('Derived, not observed');
    expect(text(found.querySelector('[data-testid="outcome"]'))).toBe('Confirmed');
    expect(found.querySelector('[data-testid="certainty"]')).toBeNull();
    expect(found.querySelector('a')!.getAttribute('href')).toBe(`/identities/detail?id=${IDENTITY}`);
    expect(all(p.el, '.graph-derived')).toHaveLength(1);
    expect(all(p.el, '.graph-derived.graph-uncertain')).toHaveLength(0);
    // Read again: what was looked for is looked for again.
    q(p.el, 'again')!.dispatchEvent(new MouseEvent('click'));
    await serve(p);
    p.http.expectOne((x) => x.url === PRINCIPAL).flush(principalAnswer(refOf(ANN), { identityId: IDENTITY }));
    await serve(p);
    expect(item(p, IDENTITY)).toBeDefined();
  });

  it('chooses none of several candidates', async () => {
    const candidates = [IDENTITY, OTHER_IDENTITY].map((identityId) => ({ identityId, anchor: refOf('hr.employee E', 'hr'), value: 'v' }));
    const p = await look({ outcome: 'AMBIGUOUS', candidates });
    expect([IDENTITY, OTHER_IDENTITY].map((id) => text(item(p, id).querySelector('[data-testid="outcome"]')))).toEqual(['Ambiguous (not resolved)', 'Ambiguous (not resolved)']);
    expect(all(p.el, '.graph-derived.graph-uncertain')).toHaveLength(2);
  });

  it('gives the outcome when there is no identity, and not that there is none', async () => {
    const p = await look({ outcome: 'UNSUPPORTED' });
    const part = section(p, ANN);
    expect(text(part)).toContain('Unsupported (no rule applies)');
    expect(all(p.el, '.graph-derived')).toHaveLength(0);
  });

  it('shows the principals of an identity and its HR record, and none of its employment', async () => {
    const { harness, http } = await open(`/graph?identity=${IDENTITY}`);
    const p: Page = { harness, http, world: SMALL, el: await settle(harness), asked: [] };
    const r = http.expectOne((x) => x.url === DETAIL);
    expect(r.request.params.get('id')).toBe(IDENTITY);
    r.flush(identityAnswer([refOf(ANN)], 'CANDIDATE'));
    await serve(p);
    expect(p.el.textContent).not.toContain('Secret');
    expect(all(p.el, '[data-testid="item"] .ref-id').map(text)).toEqual(['E-1', 'u-001']);
    expect(text(item(p, 'E-1').querySelector('[data-testid="derived"]'))).toBe('Derived: the identity is computed from this record');
    expect(text(item(p, 'u-001').querySelector('[data-testid="outcome"]'))).toBe('Candidate (not confirmed)');
    // From an identity on to what an account is related to.
    await click(p, item(p, 'u-001').querySelector('[data-testid="open"]'));
    expect(p.asked).toHaveLength(1);
    expect(here()).toContain(`/graph?identity=`);
    expect(q(section(p, ANN), 'unlinked')).toBeNull();
  });

  it('shows of many principals those that fit, and says where all of them are', async () => {
    const { harness, http } = await open(`/graph?identity=${IDENTITY}`);
    await settle(harness);
    http.expectOne((x) => x.url === DETAIL).flush(identityAnswer(Array.from({ length: 30 }, (_, i) => refOf(user(i + 1)))));
    const el = await settle(harness);
    expect(all(el, '[data-testid="item"]')).toHaveLength(20);
    expect(text(q(el, 'derived-more'))).toBe('20 of 31 shown. All of them are on the page of the identity.');
  });

  it('gives to what is derived only the places that are left', () => {
    // 58 objects observed, and an identity with 31 principals, none of them among those.
    const groups = Array.from({ length: 3 }, (_, i) => `ad.group g${i}`);
    const world: World = {
      source: 'corp-ad',
      relations: [...groups.map((g) => ({ type: 'ad.member-of', from: g, to: GROUP })), ...groups.flatMap((g, i) => Array.from({ length: 18 }, (_, j) => ({ type: 'ad.member-of', from: `ad.user m${i}-${j}`, to: g })))],
    };
    const steps: Step[] = [...[GROUP, ...groups].map((k): Step => ({ kind: 'object', ref: refOf(k) })), { kind: 'identity', id: IDENTITY }];
    const read = new Map(steps.map((s) => [
      stepKey(s),
      { state: 'ready' as const, answer: s.kind === 'identity' ? identityAnswer(Array.from({ length: 30 }, (_, i) => refOf(user(i + 1)))) : answer(world, new URLSearchParams({ type: s.ref.type, nativeId: s.ref.nativeId, limit: '20' }))! },
    ]));
    const view = buildView(steps, { steps: read, associated: new Map() }, new Numbers());
    expect(view.nodes).toHaveLength(60);
    expect(view.sections.at(-1)).toMatchObject({ derivedTotal: 31, derived: { length: 1 } });
  });

  it('opens the identity of an HR record without looking for it', async () => {
    const hr: World = { source: 'corp-ad', relations: [{ type: 'hr.reports-to', from: 'hr.employee E-1', to: 'hr.employee E-2' }], identities: { 'hr.employee E-1': IDENTITY } };
    const p = await start(hr, address('hr.employee E-1'));
    expect(q(p.el, 'look-for')).toBeNull();
    q(p.el, 'open-identity')!.dispatchEvent(new MouseEvent('click'));
    await p.harness.fixture.whenStable();
    p.el = await settle(p.harness);
    p.http.expectOne((x) => x.url === DETAIL).flush(identityAnswer([]));
    await serve(p);
    expect(sections(p)).toHaveLength(2);
    expect(opened()).toEqual([`~identity/${IDENTITY}`]);
  });
});

describe('GraphFailures', () => {
  it('asks for one thing at a time, also when more is opened meanwhile, and not for what was closed', async () => {
    const p = await start(SMALL);
    item(p, 'u-001').querySelector<HTMLElement>('[data-testid="open"]')!.click();
    p.el = await settle(p.harness);
    item(p, 'g-in').querySelector<HTMLElement>('[data-testid="open"]')!.click();
    p.el = await settle(p.harness);
    const first = p.http.match(() => true);
    expect(first.map((r) => r.request.params.get('nativeId'))).toEqual(['u-001']);
    q(section(p, ANN), 'close')!.dispatchEvent(new MouseEvent('click'));
    p.el = await settle(p.harness);
    expect(first[0].cancelled).toBe(true);
    await serve(p);
    expect(p.asked.at(-1)).toContain('nativeId=g-in');
    expect(p.asked).toHaveLength(2);
  });

  it('stops at a failure that may pass, says what was not read, and goes on after a retry', async () => {
    const p = await start(SMALL, '/graph');
    await p.harness.navigateByUrl(address(GROUP, objectStep(ANN), objectStep('ad.group g-in')));
    await serve(p, (r, doc) => (r.request.params.get('nativeId') === 'u-001' ? r.flush(null, { status: 503, statusText: 'x' }) : doc));
    expect(p.asked).toHaveLength(2);
    expect(q(section(p, ANN), 'api-error')).not.toBeNull();
    expect(text(q(section(p, 'ad.group g-in'), 'waiting'))).toBe('Not read, because a reading before it failed.');
    expect(items(section(p, GROUP))).toHaveLength(3);
    expect(status(p)).toContain('A reading failed.');
    await click(p, q(p.el, 'retry'));
    expect(p.asked).toHaveLength(4);
    expect(q(p.el, 'api-error')).toBeNull();
    expect(q(p.el, 'waiting')).toBeNull();
    expect(focused()).toBe(p.el.querySelector('h2'));
  });

  it('goes on after an object that is not known', async () => {
    const p = await start({ ...SMALL, unobserved: ['ad.user nobody'] }, address(GROUP, objectStep('ad.user nobody'), objectStep(ANN)));
    expect(p.asked).toHaveLength(3);
    expect(q(section(p, 'ad.user nobody'), 'never-observed')).not.toBeNull();
    expect(items(section(p, ANN)).length).toBeGreaterThan(0);
  });

  it.each([401, 403])('takes away the list and the drawing after a %d', async (code) => {
    const p = await start(SMALL);
    item(p, 'u-001').querySelector<HTMLElement>('[data-testid="open"]')!.click();
    await serve(p, (r) => r.flush(null, { status: code, statusText: 'x' }));
    expect(q(p.el, 'section')).toBeNull();
    expect(q(p.el, 'drawing')).toBeNull();
    expect(p.el.textContent).not.toContain('u-001');
    const page = p.harness.routeDebugElement!;
    expect(page.injector.get(GraphStore).view().sections.every((s) => s.reading.state === 'waiting')).toBe(true);
    expect(q(p.el, 'api-error')!.getAttribute('data-problem')).toBe(code === 401 ? 'unauthenticated' : 'forbidden');
  });

  it('shows nothing of an answer that contradicts itself', async () => {
    const p = await start(SMALL, '/graph');
    await p.harness.navigateByUrl(address(GROUP));
    await serve(p, (_, doc) => ({ ...doc!, remaining: 1 }));
    expect(q(p.el, 'inconsistent')).not.toBeNull();
    expect(items(p.el)).toHaveLength(0);
    await click(p, q(p.el, 'retry'));
    expect(items(p.el)).toHaveLength(3);
  });

  it('says it also when only a group was read at another state', async () => {
    const world: World = { source: 'corp-ad', relations: members(30) };
    const p = await start(world);
    expect(q(p.el, 'mixed')).toBeNull();
    p.world = { ...world, epoch: 'epoch-2' };
    await click(p, q(p.el, 'open-group'));
    expect(text(q(p.el, 'mixed'))).toContain('two states of the source corp-ad');
  });

  it('says that the source changed between two readings, until all is read again', async () => {
    const p = await start(SMALL);
    p.world = { ...SMALL, epoch: 'epoch-2' };
    await click(p, item(p, 'u-001').querySelector('[data-testid="open"]'));
    expect(text(q(p.el, 'mixed'))).toContain('two states of the source corp-ad');
    await click(p, q(p.el, 'again'));
    expect(q(p.el, 'mixed')).toBeNull();
    expect(focused()).toBe(p.el.querySelector('h2'));
    expect(sections(p)).toHaveLength(2);
  });
});

describe('GraphAnswers', () => {
  const ref: PrincipalRef = refOf(GROUP);
  const good = () => answer(SMALL, new URLSearchParams({ type: ref.type, nativeId: ref.nativeId, limit: '20' }))!;
  const check = (doc: unknown) => isNeighboursDocument(doc, ref, null, 20, 0);
  type Edit = (d: any) => unknown; // eslint-disable-line @typescript-eslint/no-explicit-any
  const edits: [string, Edit][] = [
    ['another source', (d) => (d.source = 'other')], ['no epoch', (d) => (d.epoch = '')], ['another object', (d) => (d.node.nativeId = 'x')],
    ['another type', (d) => (d.node.type = 'ad.user')], ['no time', (d) => delete d.context.evaluatedAt], ['a sum that is wrong', (d) => d.matching++],
    ['a place in the list that does not add up', (d) => { d.remaining = 5; d.next = 'x'; }], ['one returned that is not there', (d) => d.returned++], ['another place', (d) => (d.before = 1)], ['more remaining', (d) => d.remaining++],
    ['a next page of nothing', (d) => (d.next = 'x')], ['no next', (d) => delete d.next], ['a count that is wrong', (d) => d.counts[0].total++],
    ['a count of nothing', (d) => d.counts.push({ direction: 'in', relationshipType: 'x', total: 0, notObserved: 0 })],
    ['a group counted twice', (d) => d.counts.push({ ...d.counts[0] })], ['more unseen than there are', (d) => (d.counts[0].notObserved = 9)],
    ['counts of another group', (d) => (d.counts[0].direction = 'in')], ['an unknown direction', (d) => (d.neighbours[0].direction = 'up')],
    ['the wrong direction', (d) => (d.neighbours[0].direction = 'in')], ['another neighbour', (d) => (d.neighbours[0].neighbour.nativeId = 'x')],
    ['a relation of another source', (d) => (d.neighbours[0].relationship.source = 'x')], ['a relation of others', (d) => (d.neighbours[0].relationship.from.nativeId = 'x')],
    ['an unknown certainty', (d) => (d.neighbours[0].relationship.applicability = 'SURE')], ['the same neighbour twice', (d) => (d.neighbours[2] = d.neighbours[1])],
    ['an object observed without certainty', (d) => (d.neighbours[0].neighbour.applicability = null)],
    ['an object never observed with a certainty', (d) => (d.neighbours[0].neighbour.observed = false)], ['a malformed identity', (d) => (d.node.identityId = 'x')],
    ['findings that are not there', (d) => delete d.neighbours[0].relationship.findings], ['evidence that is not there', (d) => delete d.neighbours[0].relationship.evidence],
    ['a malformed age', (d) => (d.neighbours[0].relationship.evidence.positiveFreshness.age = 3)],
    ['complete with a reason', (d) => d.reading.reasons.push('x')], ['complete with a type that is not', (d) => (d.reading.types[0] = typeRead('a', 'x'))],
    ['complete without types', (d) => (d.reading.types = [])], ['not complete for no reason', (d) => (d.reading.complete = false)],
    ['a type complete with a reason', (d) => { d.reading.types[0].reasons = typeRead('a', 'x').reasons; d.reading.complete = false; }],
    ['a type twice', (d) => d.reading.types.push(d.reading.types[0])], ['a reason without a code', (d) => { d.reading.complete = false; d.reading.reasons = [{}]; }],
    ['a relation of an object with itself', (d) => { d.neighbours[0].neighbour.nativeId = 'g-big'; d.neighbours[0].relationship.to.nativeId = 'g-big'; }],
    ['limits that are not text', (d) => (d.limitations = [1])],
  ];

  it('accepts what the source answers', () => expect(check(good())).toBe(true));
  it.each(edits)('refuses %s', (_, edit) => {
    const doc = structuredClone(good());
    edit(doc);
    expect(check(doc)).toBe(false);
  });

  it('refuses more than was asked for, and an empty page before the end', () => {
    expect(isNeighboursDocument(good(), ref, null, 2, 0)).toBe(false);
    const doc = { ...good(), neighbours: [], returned: 0, remaining: 3, next: 'x' };
    expect(check(doc)).toBe(false);
  });

  it('refuses the answer to another group', () => {
    const params = new URLSearchParams({ type: ref.type, nativeId: ref.nativeId, limit: '20', direction: 'in', relationshipType: 'ad.member-of' });
    const doc = answer(SMALL, params);
    expect(isNeighboursDocument(doc, ref, { direction: 'in', relationshipType: 'ad.member-of' }, 20, 0)).toBe(true);
    expect(isNeighboursDocument(doc, ref, { direction: 'out', relationshipType: 'ad.member-of' }, 20, 0)).toBe(false);
    expect(check(doc)).toBe(false);
  });

  it('refuses the identity or the principal of another question, or without what the view needs', () => {
    expect(isIdentityAnswer(identityAnswer([refOf(ANN)]), IDENTITY)).toBe(true);
    expect(isIdentityAnswer(identityAnswer([refOf(ANN)]), OTHER_IDENTITY)).toBe(false);
    expect(isIdentityAnswer(identityAnswer([{} as PrincipalRef]), IDENTITY)).toBe(false);
    expect(isPrincipalAnswer(principalAnswer(refOf(ANN), { identityId: IDENTITY }), refOf(ANN))).toBe(true);
    expect(isPrincipalAnswer(principalAnswer(refOf(ANN), { identityId: IDENTITY }), refOf(GROUP))).toBe(false);
    expect(isPrincipalAnswer(principalAnswer(refOf(ANN), {}), refOf(ANN))).toBe(false);
    expect(isPrincipalAnswer(principalAnswer(refOf(ANN), { outcome: 'UNRESOLVED', identityId: 'x' }), refOf(ANN))).toBe(false);
  });
});

describe('GraphDrawing', () => {
  /** What the drawing says, from the drawing alone. */
  const drawn = (p: Page) => all(p.el, '[data-testid="drawn-node"]').map((n) => [...n.querySelectorAll('text')].map(text));

  it('has the objects, numbers and certainties of the list', async () => {
    const world: World = {
      source: 'corp-ad', unobserved: ['ad.group g-out'], applicability: { 'ad.group g-in': 'UNKNOWN' },
      relations: [...SMALL.relations, { type: 'ad.member-of', from: 'ad.group g-out', to: GROUP }, { type: 'ad.primary-group', from: ANN, to: GROUP }, { type: 'x.new', from: 'x.thing t', to: ANN }],
    };
    const p = await start(world, address(GROUP, objectStep(ANN)));
    expect(drawn(p)).toEqual([
      ['1 group'],
      ['3 group', 'never observed', 'link: 2 relations'],
      ['2 user', 'link: 2 relations', 'link to 3: not seen now'],
      ['4 group', 'object unknown now', 'link: uncertain'],
      ['5 other type'],
    ]);
    const numbers = new Set(all(p.el, '[data-testid="number"]').map(text));
    expect(new Set(drawn(p).map(([title]) => title.split(' ')[0]))).toEqual(numbers);
    // 1-2 and 1-3 with two relations each, 1-4, 3-2, 3-5
    expect(all(p.el, '[data-testid="drawn-line"]')).toHaveLength(5);
    expect(q(p.el, 'drawing')!.getAttribute('aria-label')).toBe('Drawing of 5 objects and 7 relations. The list has the same.');
    expect(q(p.el, 'drawing')!.getAttribute('role')).toBe('img');
    expect(q(p.el, 'drawing-frame')!.getAttribute('tabindex')).toBe('0');
    expect(all(p.el, '.graph-uncertain')).toHaveLength(2);
  });

  it('puts the arrow at the object that the relation is with, whichever of the two came first', async () => {
    const p = await start({ source: 'corp-ad', relations: [{ type: 'ad.member-of', from: ANN, to: GROUP }] });
    const arrows = (page: Page) => all(page.el, '[data-testid="drawn-line"]').map((l) => [l.getAttribute('marker-start') !== null, l.getAttribute('marker-end') !== null]);
    expect(arrows(p)).toEqual([[true, false]]);
    p.world = { source: 'corp-ad', relations: [{ type: 'ad.member-of', from: GROUP, to: ANN }] };
    await click(p, q(p.el, 'again'));
    expect(arrows(p)).toEqual([[false, true]]);
  });

  it('goes from an object to its part of the list, or to its entry', async () => {
    const p = await start(SMALL, address(GROUP, objectStep(ANN)));
    await click(p, all(p.el, '[data-testid="drawn-node"]')[2]);
    expect(focused()).toBe(section(p, ANN).querySelector('h4'));
    await click(p, all(p.el, '[data-testid="drawn-node"]')[3]);
    expect(focused()).toBe(item(p, 'g-in'));
  });

  it('says of several relations how many are not certain', () => {
    const l = (applicability: 'CONTEMPORARY' | 'UNCERTAIN' | 'NOT_OBSERVED_IN_COMPLETE_RUN') =>
      ({ kind: 'observed', id: '', from: 'a', to: 'b', relationshipType: 't', applicability }) as const;
    expect(linesText([l('CONTEMPORARY')])).toBeNull();
    expect(linesText([l('UNCERTAIN')])).toBe('uncertain');
    expect(linesText([l('CONTEMPORARY'), l('CONTEMPORARY')])).toBe('2 relations');
    expect(linesText([l('CONTEMPORARY'), l('UNCERTAIN')])).toBe('2 relations, 1 uncertain');
    expect(linesText([l('UNCERTAIN'), l('UNCERTAIN'), l('NOT_OBSERVED_IN_COMPLETE_RUN')])).toBe('3 relations, 2 uncertain, 1 not seen now');
  });

  /** Points of a path as the browser draws it, both ends included: straight parts, or one curve. */
  function points(path: string): [number, number][] {
    const v = path.match(/-?[\d.]+/g)!.map(Number);
    const at = Array.from({ length: v.length / 2 }, (_, i): [number, number] => [v[2 * i], v[2 * i + 1]]);
    const steps = Array.from({ length: 101 }, (_, i) => i / 100);
    if (path.includes('Q')) {
      const [a, c, b] = at;
      return steps.map((t) => [0, 1].map((k) => (1 - t) ** 2 * a[k] + 2 * t * (1 - t) * c[k] + t ** 2 * b[k]) as [number, number]);
    }
    return at.slice(1).flatMap((b, i) => steps.map((t): [number, number] => [at[i][0] + t * (b[0] - at[i][0]), at[i][1] + t * (b[1] - at[i][1])]));
  }

  it('puts nothing over anything else and nothing outside, words included, from one object to sixty', () => {
    // A repeatable source of numbers.
    let seed = 7;
    const random = (n: number) => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
    let [widest, highest] = [0, 0];
    for (let size = 1; size <= 60; size++) {
      const name = (i: number) => (i === 0 ? GROUP : i % 7 === 0 ? `k8s.service-account s${i}` : user(i));
      // Of three shapes: a star, a tree and one with cycles; everything uncertain has the longest words.
      const relations = Array.from({ length: size - 1 }, (_, i) => ({
        type: 'ad.member-of', from: name(i + 1), to: name(size % 3 === 0 ? 0 : random(Math.min(i + 1, 12))), applicability: 'NOT_OBSERVED_IN_COMPLETE_RUN' as const,
      }));
      const extra = size % 3 === 2 && size > 12 ? Array.from({ length: 8 }, () => ({ type: 'x', from: name(random(6)), to: name(6 + random(6)), applicability: 'UNCERTAIN' as const })) : [];
      const world: World = { source: 'corp-ad', relations: [...relations, ...extra.filter((r, i) => extra.findIndex((o) => o.from === r.from && o.to === r.to) === i)], unobserved: [name(size - 1)] };
      const steps: Step[] = Array.from({ length: Math.min(size, 13) }, (_, i) => ({ kind: 'object', ref: refOf(name(i)) }));
      const answers = new Map(steps.map((s) => {
        const ref = (s as { ref: PrincipalRef }).ref;
        const doc = answer(world, new URLSearchParams({ type: ref.type, nativeId: ref.nativeId, limit: '100' }));
        return [stepKey(s), doc === null ? { state: 'waiting' as const } : { state: 'ready' as const, answer: { ...doc, matching: Math.min(doc.matching, 20) } }];
      }));
      const view = buildView(steps, { steps: answers, associated: new Map() }, new Numbers());
      expect(view.nodes.length).toBe(size);
      const d = layout(view);
      expect(d).toEqual(layout(view));
      for (const [i, a] of d.nodes.entries()) {
        expect(a.x - a.width / 2 >= 0 && a.y - a.height / 2 >= 0 && a.x + a.width / 2 <= d.width && a.y + a.height / 2 <= d.height, `${size}: ${a.title} is outside`).toBe(true);
        // The base of the last word, as the drawing writes them.
        expect(a.words.length === 0 || BOX + 11 + (a.words.length - 1) * 14 <= a.height, `${size}: ${a.title} is higher than what is kept free`).toBe(true);
        expect(d.nodes.slice(0, i).filter((b) => Math.abs(a.x - b.x) * 2 < a.width + b.width && Math.abs(a.y - b.y) * 2 < a.height + b.height).map((b) => b.title), `${size}: ${a.title} is covered`).toEqual([]);
      }
      // No line passes behind an object or its words, not even those that close a circle, and none leaves the drawing.
      expect(d.lines.length).toBeGreaterThanOrEqual(size - 1);
      for (const line of d.lines) {
        for (const [x, y] of points(line.path)) {
          expect(x >= 0 && y >= 0 && x <= d.width && y <= d.height, `${size}: ${line.key} is outside`).toBe(true);
          const behind = d.nodes.find((b) => Math.abs(x - b.x) < b.width / 2 - 0.2 && Math.abs(y - b.y) < b.height / 2 - 0.2);
          if (behind !== undefined) throw new Error(`${size}: ${line.key} passes behind ${behind.title}`);
        }
      }
      // Where an arrow is, no line ends without one: it would seem to have it.
      const ends = d.lines.flatMap((l) => [[points(l.path)[0].join(), l.backward], [points(l.path).at(-1)!.join(), l.forward]] as [string, boolean][]);
      const arrows = new Set(ends.filter(([, arrow]) => arrow).map(([at]) => at));
      expect(ends.filter(([at, arrow]) => !arrow && arrows.has(at))).toEqual([]);
      widest = Math.max(widest, d.width);
      highest = Math.max(highest, d.height);
    }
    // It scrolls, and is not larger than it has to be.
    expect(widest).toBeLessThan(1800);
    expect(highest).toBeLessThan(2400);
  }, 30_000);
});

describe('GraphRecordedAnswers', () => {
  const asked = (r: RECORDED.Recorded) => new URL(r.request.replace('GET ', ''), 'http://core');
  const ofRecord = (r: RECORDED.Recorded) => {
    const u = asked(r);
    const source = u.pathname.split('/').at(-2)!;
    return { ref: { source, type: u.searchParams.get('type')!, nativeId: u.searchParams.get('nativeId')! }, params: u.searchParams };
  };
  const answered = Object.entries(RECORDED).filter(([, r]) => r.status === 200);
  /** Opens the page on a recorded object: whatever it asks has to be one of the recorded requests, word for word. */
  async function replay(first: RECORDED.Recorded, ...opened: string[]): Promise<Page> {
    const { ref } = ofRecord(first);
    const { harness, http } = await open(address(`${ref.type} ${ref.nativeId}`, ...opened).replace('source=corp-ad', `source=${ref.source}`));
    const p: Page = { harness, http, world: SMALL, el: await settle(harness), asked: [] };
    await fromRecords(p);
    return p;
  }
  async function fromRecords(p: Page, changed = false) {
    await serve(p, (r) => {
      const url = `${r.request.url}?${r.request.params.toString()}`;
      // The same request was recorded before and after the source had changed.
      const found = Object.values(RECORDED).filter((d) => changed || d.status !== 409).sort((a, b) => b.status - a.status).find((d) => asked(d).pathname + '?' + [...asked(d).searchParams].map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('&') === url);
      if (found === undefined) throw new Error(`not recorded: ${url}`);
      if (found.status !== 200) return void r.flush(null, { status: found.status, statusText: 'x' });
      return found.response;
    });
  }

  it.each(answered)('%s has the shape that the page relies on, and answers its question', (_, r) => {
    expect(violations(r.response, NEIGHBOURS)).toEqual([]);
    const { ref, params } = ofRecord(r);
    const group = params.has('direction') ? { direction: params.get('direction') as 'in', relationshipType: params.get('relationshipType')! } : null;
    expect(isNeighboursDocument(r.response, ref, group, 20, params.has('cursor') ? 20 : 0)).toBe(true);
  });

  it.each(answered.filter(([name]) => !/^LARGE_/.test(name)))('%s says the same in the list and in the drawing', async (_, r) => {
    const p = await replay(r);
    const word: Record<string, string> = { Contemporary: '', Uncertain: 'uncertain', 'Not observed in a complete run (not proof of deletion)': 'not seen now' };
    const list = new Map<string, string[]>();
    for (const i of items(p.el)) {
      const number = text(i.querySelector('[data-testid="number"]'));
      list.set(number, [...(list.get(number) ?? []), word[text(i.querySelector('[data-testid="certainty"]'))]]);
    }
    const drawn = new Map(all(p.el, '[data-testid="drawn-node"]').slice(1).map((n) => {
      const [title, ...words] = [...n.querySelectorAll('text')].map(text);
      return [title.split(' ')[0], words.filter((w) => w.startsWith('link: ')).map((w) => w.slice(6)).join()];
    }));
    expect([...drawn.keys()].sort()).toEqual([...list.keys()].sort());
    for (const [number, certainties] of list) {
      const unsure = certainties.filter((c) => c !== '');
      expect(drawn.get(number)).toBe(certainties.length === 1 ? certainties[0] : unsure.length === 0 ? `${certainties.length} relations` : `${certainties.length} relations, ${unsure.length} ${unsure[0]}`);
    }
    expect(all(p.el, '[data-testid="drawn-line"]')).toHaveLength(list.size);
  });

  it('goes through a group of 2,500 members a page at a time', async () => {
    const p = await replay(RECORDED.LARGE);
    expect(all(p.el, 'h5').map(text)).toEqual(['Groups it is a direct member of: 1', 'Direct members: 2500, of which 12 not observed in the latest complete reading']);
    all(p.el, '[data-testid="open-group"]')[1].dispatchEvent(new MouseEvent('click'));
    await fromRecords(p);
    expect(text(q(p.el, 'range'))).toBe('Shown 1 to 20 of 2500');
    q(p.el, 'next')!.dispatchEvent(new MouseEvent('click'));
    await fromRecords(p);
    expect(text(q(p.el, 'range'))).toBe('Shown 21 to 40 of 2500');
    expect(items(p.el)).toHaveLength(20);
    q(p.el, 'first')!.dispatchEvent(new MouseEvent('click'));
    await fromRecords(p);
    q(p.el, 'next')!.dispatchEvent(new MouseEvent('click'));
    await fromRecords(p, true);
    expect(text(q(p.el, 'range'))).toBe('Shown 1 to 20 of 2500');
    expect(q(p.el, 'restarted')).not.toBeNull();
  });

  it('goes round a cycle and back without a new object', async () => {
    const { ref } = ofRecord(RECORDED.CYCLE_B);
    const p = await replay(RECORDED.CYCLE_A, stepKey({ kind: 'object', ref }));
    const nodes = all(p.el, '[data-testid="drawn-node"]').length;
    expect(sections(p)).toHaveLength(2);
    expect(nodes).toBe(new Set(all(p.el, '[data-testid="number"]').map(text)).size);
    expect(all(p.el, '[data-testid="unlinked"]')).toHaveLength(0);
  });

  it.each([
    ['NONE_COMPLETE', 'none'], ['NONE_PARTIAL', 'unknown'], ['NO_TYPES', 'no-types'], ['ALL_GONE', 'all-gone'], ['NEVER_PUBLISHED', 'own-never'], ['NOT_KNOWN', 'never-observed'],
  ] as const)('%s says "%s", and none of the others', async (name, said) => {
    const p = await replay(RECORDED[name]);
    expect(['none', 'unknown', 'no-types', 'all-gone', 'own-never', 'never-observed'].filter((id) => q(p.el, id) !== null)).toEqual([said]);
  });

  it('keeps what was read well in Kubernetes apart from what is never certain', async () => {
    const p = await replay(RECORDED.KUBERNETES);
    expect(text(q(p.el, 'types-whole'))).toBe('k8s.has-rule k8s.has-subject');
    expect(text(q(p.el, 'types-partial'))).toBe(
      'k8s.binds-role This reading cannot establish that something is absent. (absence not eligible) It joins two readings, or was not read at one moment, so what it does not show may exist. (insufficient consistency) [2 parts of the source, for example namespace:payments, namespace:web]',
    );
    expect(q(p.el, 'maybe-others')).not.toBeNull();
  });

  it('gives the reasons that hold for the whole source or for the object', async () => {
    const p = await replay(RECORDED.NEVER_PUBLISHED);
    expect(text(q(p.el, 'source-reasons'))).toBe('Relations name this object, and it was never observed itself. (object never observed)');
    expect(q(p.el, 'maybe-others')).not.toBeNull();
  });

  it('opens the identity of an HR record that the core gives', async () => {
    const p = await replay(RECORDED.HR_RECORD);
    expect(q(p.el, 'open-identity')).not.toBeNull();
  });
});

describe('GraphHostileText', () => {
  const WORLD: World = {
    ...SMALL, types: [typeRead('ad.member-of', 'entry-partial')], reasons: ['source-not-configured'],
    relations: [{ ...SMALL.relations[1] }],
  };
  const params = new URLSearchParams({ type: 'ad.group', nativeId: 'g-big', limit: '20' });
  const good = answer(WORLD, params)!;
  good.reading.types[0].reasons[0].detail = 'a detail';

  it('shows by its code what reverses text, wherever a source can write it, in the list and in the drawing', async () => {
    const p = await start(WORLD);
    let shown = 0;
    for (const [place, doc] of overridden(good)) {
      // The core alone writes these, from fixed lists or by itself.
      if (['epoch', 'next', 'limitations.0'].includes(place)) continue;
      // An answer about another object is refused: what names it carries the same text in every place.
      const whole = /neighbour\.|relationship\.from/.test(place) ? JSON.parse(JSON.stringify(good).replaceAll('g-in', 'g-\u202Ein')) : doc;
      p.el.querySelector<HTMLElement>('[data-testid="again"]')!.click();
      await serve(p, () => whole);
      expect(carriesOverride(p.el), place).toBe(false);
      expect([...p.el.querySelectorAll('svg text')].some((t) => t.textContent!.includes('\u202E')), place).toBe(false);
      shown += p.el.textContent!.includes('‹U+202E›') ? 1 : 0;
    }
    expect(shown).toBeGreaterThan(5);
  });
});

describe('GraphLinks', () => {
  it('has a link on the page of a principal and on that of an identity', async () => {
    const { harness, http } = await open(`/principals/detail?source=${ALICE_AD.source}&type=${ALICE_AD.type}&nativeId=${ALICE_AD.nativeId}`);
    http.expectOne((r) => r.url.endsWith('/identity/principal')).flush(principalDetail(0));
    let el = await settle(harness);
    const query = (href: string | null) => TestBed.inject(Router).parseUrl(href!).queryParams;
    expect(query(q(el, 'relations')!.getAttribute('href'))).toEqual({ ...ALICE_AD });
    expect(q(el, 'relations')!.getAttribute('href')).toMatch(/^\/graph\?/);
    await harness.navigateByUrl(`/identities/detail?id=${ID_ALICE}`);
    TestBed.tick();
    http.expectOne((r) => r.url.endsWith('/identity/identity')).flush(identityDetail());
    el = await settle(harness);
    expect(query(q(el, 'relations')!.getAttribute('href'))).toEqual({ identity: ID_ALICE });
  });

  it('leads back to the page of each object', async () => {
    const world: World = { source: 'corp-ad', relations: [{ type: 'pg.owned-by', from: 'pg.relation 1.2', to: 'pg.role 10' }] };
    const p = await start(world, address('pg.role 10'));
    expect(section(p, 'pg.role 10').querySelector('a')!.getAttribute('href')).toBe('/principals/detail?source=corp-ad&type=pg.role&nativeId=10');
    expect(item(p, '1.2').querySelector('a')!.getAttribute('href')).toBe('/sources/corp-ad');
    expect(text(item(p, '1.2').querySelector('a'))).toBe('Source page of 2');
    expect(text(item(p, '1.2').querySelector('[data-testid="open"]'))).toBe('Open 2');
  });
});

describe('GraphText', () => {
  it('has words for every type, in both directions, that fit in the drawing', () => {
    for (const type of KNOWN_TYPES.kinds) {
      expect(kindText(type)).not.toBe(type);
      expect(kindWord(type).length).toBeLessThan(13);
    }
    for (const relationshipType of KNOWN_TYPES.relations) {
      const [out, into] = (['out', 'in'] as const).map((direction) => groupText({ direction, relationshipType }));
      expect(out).not.toBe(into);
      expect(`${out}${into}`).not.toContain(relationshipType);
    }
  });
  it('shows a type that it does not know as it is', () => {
    expect(kindText('x.new')).toBe('x.new');
    expect(kindWord('x.new')).toBe('other type');
    expect((['out', 'in'] as const).map((direction) => groupText({ direction, relationshipType: 'x.y' }))).toEqual(['Relations from it: x.y', 'Relations to it: x.y']);
  });
});
