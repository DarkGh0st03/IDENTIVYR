#!/usr/bin/env python3
"""Deliberate faults in the relations page of the console (UIR-005), run by the runner of the access page (M2-12).

    tools/mutation/graph_console.py [TEXT ...]    only the faults whose name contains one of the texts
"""
import sys

import m2_12_access_console as runner

runner.ACCESS = "src/app/graph/"
runner.SPECS = "graph.spec.ts"
API, VIEW, STORE, LAYOUT = "graph-api.ts", "graph-view.ts", "graph-store.ts", "graph-layout.ts"
PAGE, HTML, ITEMS, DRAWING, TEXT = "graph.page.ts", "graph.page.html", "graph-items.ts", "graph-drawing.ts", "graph-text.ts"

runner.FAULTS = [
    # The address
    ("a step in the address twice", API, "step === null || keys.has(value)", "step === null"),
    ("a group of what was not opened", API, "if (step.kind === 'group' && !keys", "if (step.kind === 'group' && steps.length > 99 && !keys"),
    ("any number of openings from an address", API, "if (opened.length > MAX_OPENINGS)", "if (opened.length > 1000)"),
    ("an address of any length", API, "addressLength(steps) > MAX_ADDRESS ? null", "addressLength(steps) > 1e9 ? null"),
    ("an identifier that is too long", API, "&& ref.nativeId.length <= MAX_NATIVE_ID", ""),
    ("an identity and an object together", PAGE, "&& [source, type, nativeId].every((v) => v === undefined) ?", "?"),
    # What an answer has to agree with
    ("numbers that do not add up", API, "before + neighbours.length + (remaining as number) === matching &&", ""),
    ("totals that do not add up", API, "asked.reduce((sum, c) => sum + c.total, 0) === matching &&", ""),
    ("an answer about another object", API, " || !same(value['node'], ref)", ""),
    ("a relation of others", API, "same(own, ref) && !same(other, ref) && ", ""),
    ("a neighbour that the relation does not name", API, " && same(value['neighbour'], other)", ""),
    ("complete with a type that is not", API, "value['complete'] === whole", "true"),
    ("more than was asked for", API, "neighbours.length <= limit &&", ""),
    ("no next page while some remain", API, "(next === null) === (remaining === 0) &&", ""),
    ("an object observed without a certainty", API, "? isApplicability(applicability) && (identityId", "? (identityId"),
    ("the identity of another question", API, "value['identity']['identityId'] === id && ", ""),
    # Which readings, and how many
    ("a reading that asks for more than fits", STORE, "Math.min(PAGE, this.free(step))", "Math.max(1, Math.min(PAGE, MAX))".replace("MAX", "60")),
    ("the places of the page before count against the next", STORE, "    this.put(key, { state: 'waiting' });\n    this.next();\n  }\n\n  /** The identity", "    this.ask(step, key);\n  }\n\n  /** The identity"),
    ("what was closed is still read", STORE, "this.active !== null && !kept.has(this.active.key)", "this.active !== null && this.active.key === 'x' && !kept.has(this.active.key)"),
    ("the certainty of the drawing in other words", TEXT, "UNCERTAIN: 'uncertain'", "UNCERTAIN: 'unsure'"),
    ("the reason of a type without its detail", PAGE, "` ${reasonText(r.detail)}`", "''"),
    ("two readings at once", STORE, "if (this.active !== null || this.halted()", "if (this.halted()"),
    ("readings go on after a failure", STORE, "this.halted.set(PROBLEM_TEXT[classifyError(error)].retryable &&", "this.halted.set(!PROBLEM_TEXT[classifyError(error)].retryable &&"),
    ("a retry reads everything again", STORE, "steps: new Map(passed(steps).filter(([, r]) => r.state !== 'skipped'))", "steps: new Map()"),
    ("a change between two pages is a failure", STORE, "if (cursor !== null && over)", "if (cursor === 'x' && over)"),
    ("a list that began again does not say so", STORE, "this.restarted.add(key);", ""),
    ("what did not fit is never asked for again", STORE, "&& r.state !== 'no-room' ", ""),
    ("the list outlives a refusal", STORE, "if (this.refusal() !== null || !auth", "if (!auth"),
    ("the identity that was looked for is lost with a new reading", STORE, "associated: new Map(looked.map((key) => [key, { state: 'waiting' }]))", "associated: new Map()"),
    ("the identity is looked for by itself", STORE, "    this.halted.set(false);\n    this.next();\n  }\n\n  /** Every",
     "    this.halted.set(false);\n    const first = steps[0];\n    if (first?.kind === 'object') this.associate(objectKey(first.ref), { state: 'waiting' });\n    this.next();\n  }\n\n  /** Every"),
    # What the view is made of
    ("list or groups by what came", VIEW, "section.whole = answer.matching <= PAGE", "section.whole = answer.remaining === 0"),
    ("numbers given again", VIEW, "?? this.given.size + 1", "?? (this.given.size % 5) + 1"),
    ("numbers of the view before", STORE, "      this.numbers = new Numbers();\n", ""),
    ("two states of a source without a word", VIEW, "e.size > 1", "e.size > 9"),
    ("the state of a group is not compared", VIEW, "        note(its.answer);\n", ""),
    ("what is derived takes more places than are left", VIEW, "free-- <= 0", "free-- <= -5"),
    ("a first candidate chosen", VIEW, "candidates.map((c) => c.identityId)", "candidates.slice(0, 1).map((c) => c.identityId)"),
    ("derived objects beyond the sixty", VIEW, "    if (fit === PAGE || (!nodes", "    if ((!nodes"),
    ("an object that nothing leads to is not told", VIEW, "s.linked = reached.has(s.node.key)", "s.linked = true"),
    # What the page says
    ("nothing observed, whatever was read", HTML, "@if (doc.reading.complete) {", "@if (doc.source) {"),
    ("nothing observed, without the source", HTML, "observed in the parts of {{ doc.source }} that this core", "observed in the parts that this core"),
    ("nothing observed, as if all of the source were read", HTML, "in the parts of {{ doc.source }} that this core is configured to read, for", "in {{ doc.source }}, for"),
    ("read whole, without saying of what", HTML, "Whole means in the parts of the source that this core is configured to read. Of the others it knows nothing.", ""),
    ("nothing observed, without the types", HTML, "@for (t of types(doc, true); track t.relationshipType) {<span", "@for (t of types(doc, false); track t.relationshipType) {<span"),
    ("no types is an unknown like the others", HTML, "doc.reading.types.length === 0", "doc.reading.types.length === 99"),
    ("the types read whole are those that were not", HTML, "@for (t of types(doc, true); track t.relationshipType) {\n", "@for (t of types(doc, false); track t.relationshipType) {\n"),
    ("none seen again is not told", PAGE, "c.notObserved === c.total", "c.notObserved > c.total"),
    ("none seen again, when one group was not", PAGE, "doc.counts.every", "doc.counts.some"),
    ("others may be missing, not told", HTML, "@if (!doc.reading.complete) {", "@if (!doc.source) {"),
    ("not known is an error like the others", PAGE, "=== 'not-found'", "=== 'busy'"),
    ("what is not observed any more is not counted", PAGE, "return notObserved === 0 ?", "return notObserved >= 0 ?"),
    ("the openings that were not made are not named", HTML, "@if (missing.length > 0)", "@if (missing.length > 99)"),
    ("a path is not said not to be an access", HTML, "<strong>A path here is not an access.</strong>", ""),
    ("the certainty of a relation is not told", ITEMS, "{{ certainty(r.applicability) }}", "Contemporary"),
    ("an object never observed is not told", ITEMS, "@if (i.node.observed === false)", "@if (i.node.observed === null)"),
    ("a derived line looks observed", ITEMS, "Derived, not observed", "Observed"),
    ("hostile text as it is", ITEMS, "return visible(ref?.nativeId ?? identityId ?? '')", "return ref?.nativeId ?? identityId ?? ''"),
    ("in and out exchanged", TEXT, "text[direction === 'out' ? 0 : 1]", "text[direction === 'out' ? 1 : 0]"),
    # Commands
    ("more openings than allowed", PAGE, "steps.length - 1 > MAX_OPENINGS", "steps.length - 1 > 99"),
    ("an opening without a place", PAGE, "this.store.free(step) === 0", "this.store.free(step) < 0"),
    ("an address too long to open again", PAGE, "addressLength(steps) > MAX_ADDRESS", "addressLength(steps) > 1e9"),
    ("the focus is lost with Close", PAGE, "`item:${s.node.key}`)", "`gone`)"),
    ("the focus is lost with Back", PAGE, "active === null || active === document.body", "active === null"),
    ("the focus is lost with the next page", PAGE, "    this.store.turn(step, to);\n    this.focus(focus);", "    this.store.turn(step, to);"),
    ("the focus is lost with a new reading", PAGE, "    this.heading().nativeElement.focus();\n    this.begin();\n    this.store.again();", "    this.begin();\n    this.store.again();"),
    ("nothing is said after a command", PAGE, "this.message.set(failed ?", "if (failed) this.message.set(failed ?"),
    # The drawing
    ("objects one over another", LAYOUT, "y += tall.get(key)!;", "y += tall.get(key)! / 2;"),
    ("an object without a place for what hangs from it", LAYOUT, "Math.max(placed.get(key)!.height + ROOM, all)", "placed.get(key)!.height + ROOM"),
    ("two objects joined, on two sides", LAYOUT, "&& one !== two)", "&& one === two)"),
    ("columns of any width", LAYOUT, "Object.assign(placed.get(key)!, { width, x:", "Object.assign(placed.get(key)!, { x:"),
    ("lines out of a column, further than the next", LAYOUT, "most: 50 }", "most: 150 }"),
    ("lines within a column straight", LAYOUT, "if (a.at.x === b.at.x)", "if (a === b)"),
    ("a line without an arrow ends at one", LAYOUT, "(e.arrow ? PORT : -PORT)", "PORT"),
    ("the arrow at the other end", LAYOUT, "l.kind === 'observed' && l.from === pair.a)", "l.kind === 'observed' && l.to === pair.a)"),
    ("the arrow at the first end too", LAYOUT, "l.kind === 'observed' && l.from === pair.b)", "l.kind === 'observed')"),
    ("the line of a candidate looks certain", LAYOUT, "l.outcome !== null && l.outcome !== 'CONFIRMED'", "false"),
    ("words outside what is kept free", LAYOUT, "height: BOX + words.length * ROW", "height: BOX"),
    ("an uncertain line without its word", LAYOUT, "line.kind === 'observed' ? CERTAINTY_WORD[line.applicability]", "line.kind === 'observed' ? null"),
    ("several lines told as one", LAYOUT, "if (lines.length === 1)", "if (lines.length >= 1)"),
    ("an object never observed looks observed", LAYOUT, "if (node.observed === false)", "if (node.observed === null)"),
    ("the line to another object looks like its own", LAYOUT, "inner ? `link: ${text}`", "text ? `link: ${text}`"),
    ("the drawing has no description", DRAWING, '[attr.aria-label]="description()"', ""),
    ("the frame cannot be scrolled with the keyboard", DRAWING, 'tabindex="0" role="region"', 'role="region"'),
    ("a click in the drawing goes nowhere", DRAWING, '(click)="chosen.emit(p.node.key)"', ""),
    ("no link from a principal", "../identity/principal-detail.page.ts", "[routerLink]=\"['/graph']\"", "[routerLink]=\"['/access']\""),
    ("no link from an identity", "../identity/identity-detail.page.ts", "{ identity: d.identity.identityId }", "{ id: d.identity.identityId }"),
]

if __name__ == "__main__":
    sys.exit(runner.main(sys.argv[1:]))
