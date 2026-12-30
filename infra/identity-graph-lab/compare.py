#!/usr/bin/env python3
"""Compares the neighbours that the graph view finds with the relationships that the source itself has (UIR-005).

  compare.py EDGES NEIGHBOURS [--at-least N]

EDGES has one line for each relationship of the source, "type, id, relationship type, type, id", written by a program that
shares nothing with the connector. NEIGHBOURS is the output of NeighboursReal. Every relationship must be found from both of
its ends, once, and nothing else may be found. Exit status 0 when both sides agree and there were at least N relationships.
"""
import argparse
import collections
import sys


def lines(path):
    with open(path, encoding="utf-8") as f:
        return [tuple(line.rstrip("\n").split("\t")) for line in f if line.strip()]


parser = argparse.ArgumentParser()
parser.add_argument("edges")
parser.add_argument("neighbours")
parser.add_argument("--at-least", type=int, default=1)
args = parser.parse_args()

edges = set(lines(args.edges))
expected = {(ft, fi, "OUT", r, tt, ti) for ft, fi, r, tt, ti in edges} | {(tt, ti, "IN", r, ft, fi) for ft, fi, r, tt, ti in edges}
found = lines(args.neighbours)
twice = [n for n, times in collections.Counter(found).items() if times > 1]
wrong = [("only in the source", n) for n in sorted(expected - set(found))] + [("only in the answer", n) for n in sorted(set(found) - expected)] \
    + [("shown twice", n) for n in twice]
for what, n in wrong[:20]:
    print(what, " ".join(n))
objects = collections.Counter(n[:2] for n in found)
print(f"relationships of the source {len(edges)}, neighbours expected {len(expected)}, found {len(found)}, wrong {len(wrong)}; "
      f"objects with neighbours {len(objects)}, most neighbours of one object {max(objects.values(), default=0)}")
for r, n in sorted(collections.Counter(e[2] for e in edges).items()):
    print(f"  {r} {n}")
if len(edges) < args.at_least:
    print(f"FAIL: fewer than {args.at_least} relationships")
sys.exit(1 if wrong or len(edges) < args.at_least else 0)
