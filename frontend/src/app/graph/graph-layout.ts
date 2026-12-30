import { CERTAINTY_WORD, OUTCOME_WORD, kindWord } from './graph-text';
import { GraphNode, GraphView, Line } from './graph-view';

/*
 * Where the drawing puts each object: in columns on the two sides of the start, one column for each step away from it, always
 * the same for the same view. Every line stays in the space between two columns, so none passes behind an object that it is
 * not of: it would look like a relation of that one. What a line has to say in words stands with the object at its outer end.
 */

export interface PlacedNode {
  node: GraphNode;
  /** The centre, and the size with the words under the box. */
  x: number;
  y: number;
  width: number;
  height: number;
  title: string;
  words: string[];
}

export interface PlacedLine {
  key: string;
  /** The path, from the first object to the second. */
  path: string;
  derived: boolean;
  uncertain: boolean;
  /** An arrow at the second end, and at the first: from what has the relation to what it is with. */
  forward: boolean;
  backward: boolean;
}

export interface Drawing {
  nodes: PlacedNode[];
  lines: PlacedLine[];
  width: number;
  height: number;
}

export const BOX = 26;
const ROW = 14;
const LETTER = 6.6;
const MARGIN = 10;
/** Between two objects of a column, and between two columns. More where the lines would be too steep. */
const ROOM = 12;
const GAP = { least: 70, most: 200 };
/** How far a line between two objects of the same column goes out of it: always less than the space between two columns. */
const BULGE = { least: 20, most: 50 };
/** How far from the middle of the side of a box its lines end, and how long they are level there. */
const PORT = 6;
const STUB = 14;

const wordOf = (line: Line): string | null =>
  line.kind === 'observed' ? CERTAINTY_WORD[line.applicability] : line.outcome === null ? 'derived' : (OUTCOME_WORD[line.outcome] ?? 'derived');

/** The words of all lines between the same two objects: one alone by its word, several by their number and what is not certain. */
export function linesText(lines: readonly Line[]): string | null {
  if (lines.length === 1) {
    return wordOf(lines[0]);
  }
  const words = lines.flatMap((l) => wordOf(l) ?? []);
  const kinds = [...new Set(words)].map((w) => `${words.filter((x) => x === w).length} ${w}`);
  return [`${lines.length} relations`, ...kinds].join(', ');
}

function stateWord(node: GraphNode): string | null {
  if (node.observed === false) {
    return 'never observed';
  }
  return node.applicability === null ? null : CERTAINTY_WORD[node.applicability];
}

interface Pair {
  key: string;
  a: string;
  b: string;
  lines: Line[];
}

export function layout(view: GraphView): Drawing {
  if (view.nodes.length === 0) {
    return { nodes: [], lines: [], width: 0, height: 0 };
  }
  const order = new Map(view.nodes.map((n, i) => [n.key, i]));
  const pairs = new Map<string, Pair>();
  for (const line of view.lines) {
    const [a, b] = order.get(line.from)! <= order.get(line.to)! ? [line.from, line.to] : [line.to, line.from];
    const key = JSON.stringify([a, b]);
    const pair = pairs.get(key) ?? { key, a, b, lines: [] };
    pair.lines.push(line);
    pairs.set(key, pair);
  }

  // A tree over the view, breadth first from the start. An object that no line reaches begins one of its own, beside the start.
  const start = view.nodes[0].key;
  const children = new Map<string, string[]>(view.nodes.map((n) => [n.key, []]));
  const near = new Map<string, string[]>(view.nodes.map((n) => [n.key, []]));
  for (const { a, b } of pairs.values()) {
    near.get(a)!.push(b);
    near.get(b)!.push(a);
  }
  const parent = new Map<string, string | null>([[start, null]]);
  const queue = [start];
  const walk = () => {
    for (let key = queue.shift(); key !== undefined; key = queue.shift()) {
      for (const next of near.get(key)!) {
        if (!parent.has(next)) {
          parent.set(next, key);
          children.get(key)!.push(next);
          queue.push(next);
        }
      }
    }
  };
  walk();
  for (const { key } of view.nodes) {
    if (!parent.has(key)) {
      parent.set(key, null);
      children.get(start)!.push(key);
      queue.push(key);
      walk();
    }
  }

  const placed = new Map<string, PlacedNode>();
  for (const node of view.nodes) {
    const title = `${node.number} ${node.ref === null ? 'identity' : kindWord(node.ref.type)}`;
    const words: string[] = [];
    const state = stateWord(node);
    if (state !== null) {
      words.push(state === 'never observed' ? state : `object ${state}`);
    }
    for (const pair of pairs.values()) {
      const outer = parent.get(pair.b) === pair.a ? pair.b : parent.get(pair.a) === pair.b ? pair.a : pair.b;
      const text = outer === node.key ? linesText(pair.lines) : null;
      if (text === null) {
        continue;
      }
      const other = view.nodes[order.get(outer === pair.b ? pair.a : pair.b)!];
      const inner = parent.get(node.key) === other.key;
      words.push(inner ? `link: ${text}` : `link to ${other.number}: ${text}`);
    }
    const width = Math.ceil(Math.max(...[title, ...words].map((t) => t.length)) * LETTER) + 14;
    placed.set(node.key, { node, x: 0, y: 0, width, height: BOX + words.length * ROW, title, words });
  }

  // What a relation joins away from the start stays on one side. By steps, the two ends are then at most one column apart.
  const branch = new Map<string, string>();
  for (const [key, from] of parent) {
    branch.set(key, from === null || from === start ? key : branch.get(from)!);
  }
  for (const { a, b } of pairs.values()) {
    const [one, two] = [branch.get(a)!, branch.get(b)!];
    if (a !== start && b !== start && one !== two) {
      for (const [key, of] of branch) {
        if (of === two) {
          branch.set(key, one);
        }
      }
    }
  }
  // The height of an object with all that hangs from it.
  const tall = new Map<string, number>();
  const measure = (key: string): number => {
    const all = children.get(key)!.reduce((sum, c) => sum + measure(c), 0);
    tall.set(key, Math.max(placed.get(key)!.height + ROOM, all));
    return tall.get(key)!;
  };
  measure(start);
  const first = children.get(start)!;
  const total = first.reduce((sum, c) => sum + tall.get(c)!, 0);
  const sides: Record<Side, string[]> = { 1: [], '-1': [] };
  let right = 0;
  for (const name of new Set(first.map((c) => branch.get(c)!))) {
    const together = first.filter((c) => branch.get(c) === name);
    const height = together.reduce((sum, c) => sum + tall.get(c)!, 0);
    const side: Side = right + height / 2 <= total / 2 ? 1 : -1;
    right += side === 1 ? height : 0;
    sides[side].push(...together);
  }

  const home = placed.get(start)!;
  const sideOf = new Map<string, Side>();
  for (const side of [1, -1] as const) {
    let column: { keys: string[]; from: PlacedNode }[] = [{ keys: sides[side], from: home }];
    let edge = home.width / 2;
    while (column.some((c) => c.keys.length > 0)) {
      let steepest = 0;
      for (const { keys, from } of column) {
        let y = from.y - keys.reduce((sum, k) => sum + tall.get(k)!, 0) / 2;
        for (const key of keys) {
          placed.get(key)!.y = y + tall.get(key)! / 2;
          y += tall.get(key)!;
          steepest = Math.max(steepest, Math.abs(placed.get(key)!.y - from.y));
        }
      }
      const keys = column.flatMap((c) => c.keys);
      const width = Math.max(...keys.map((k) => placed.get(k)!.width));
      edge += Math.min(GAP.most, Math.max(GAP.least, steepest / 3));
      for (const key of keys) {
        // All as wide as the widest, so that no line on its way to another one meets a corner.
        Object.assign(placed.get(key)!, { width, x: side * (edge + width / 2) });
        sideOf.set(key, side);
      }
      edge += width;
      column = keys.map((k) => ({ keys: children.get(k)!, from: placed.get(k)! }));
    }
  }

  const done = [...placed.values()];
  const left = Math.min(...done.map((p) => p.x - p.width / 2)) - BULGE.most - MARGIN;
  const top = Math.min(...done.map((p) => p.y - p.height / 2)) - MARGIN;
  for (const p of done) {
    p.x -= left;
    p.y -= top;
  }
  return {
    nodes: view.nodes.map((n) => placed.get(n.key)!),
    lines: [...pairs.values()].map((pair) => {
      const forward = pair.lines.some((l) => l.kind === 'observed' && l.from === pair.a);
      const backward = pair.lines.some((l) => l.kind === 'observed' && l.from === pair.b);
      return {
        key: pair.key,
        path: path({ at: placed.get(pair.a)!, arrow: backward }, { at: placed.get(pair.b)!, arrow: forward }, sideOf.get(pair.b)!),
        derived: pair.lines.some((l) => l.kind === 'derived'),
        uncertain: pair.lines.some((l) => (l.kind === 'observed' ? l.applicability !== 'CONTEMPORARY' : l.outcome !== null && l.outcome !== 'CONFIRMED')),
        forward, backward,
      };
    }),
    width: Math.ceil(Math.max(...done.map((p) => p.x + p.width / 2)) + BULGE.most + MARGIN),
    height: Math.ceil(Math.max(...done.map((p) => p.y + p.height / 2)) + MARGIN),
  };
}

/** Right or left of the start. */
type Side = 1 | -1;

interface End {
  at: PlacedNode;
  arrow: boolean;
}

/**
 * From the side of one box to the side of the other; between two of the same column, out of it and back. The lines that end
 * at a box with an arrow meet in one place, so that the arrows are one, and those without it leave from another.
 */
function path(a: End, b: End, side: Side): string {
  const n = (value: number) => Math.round(value * 10) / 10;
  const [ya, yb] = [a, b].map((e) => boxCentre(e.at).y + (e.arrow ? PORT : -PORT));
  if (a.at.x === b.at.x) {
    const x = a.at.x + (side * a.at.width) / 2;
    const out = 2 * side * Math.min(BULGE.most, Math.max(BULGE.least, Math.abs(yb - ya) / 8));
    return `M${n(x)} ${n(ya)} Q${n(x + out)} ${n((ya + yb) / 2)} ${n(x)} ${n(yb)}`;
  }
  const to = a.at.x < b.at.x ? 1 : -1;
  const [xa, xb] = [a.at.x + (to * a.at.width) / 2, b.at.x - (to * b.at.width) / 2];
  return `M${n(xa)} ${n(ya)} L${n(xa + to * STUB)} ${n(ya)} L${n(xb - to * STUB)} ${n(yb)} L${n(xb)} ${n(yb)}`;
}

export const boxCentre = (p: PlacedNode) => ({ x: p.x, y: p.y - p.height / 2 + BOX / 2 });
