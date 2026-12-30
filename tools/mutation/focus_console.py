#!/usr/bin/env python3
"""Deliberate faults in where the keyboard focus goes on the console's pages, run by the runner of the access page (M2-12).

    tools/mutation/focus_console.py [TEXT ...]    only the faults whose name contains one of the texts
"""
import sys

import m2_12_access_console as runner

runner.ACCESS = "src/app/"
runner.SPECS = "focus.spec.ts"
UI, SOURCES = "identity/identity-ui.ts", "identity/sources.page.ts"
FINDING, PRINCIPAL = "governance/finding-detail.page.ts", "identity/principal-detail.page.ts"
EVALUATION = "governance/evaluation.page.ts"
source = (runner.FRONTEND / runner.ACCESS / SOURCES).read_text(encoding="utf-8")
DETAIL = source[source.index("(retry)=") + 1 :]
DETAIL = DETAIL[DETAIL.index("<h2 #heading") : DETAIL.index("(retry)=") + len('(retry)="heading.focus(); ')]
RETRY = "heading.focus(); page.retry()"


def heading(name, file, title):
    """The heading written again with the document: another element, as it was."""
    line = f'<h2 #heading tabindex="-1"{title}>{{{{ title() }}}}</h2>'
    return (name, file, line, f"@if (title(); as t) {{@for (x of [t]; track x) {{<h2 tabindex=\"-1\"{title}>{{{{ x }}}}</h2>}}}}<span #heading></span>")


runner.FAULTS = [
    heading("the heading of a finding is replaced", FINDING, ""),
    heading("the heading of a principal is replaced", PRINCIPAL, ' data-testid="entity-heading"'),
    ("a finding without its rule in the heading", FINDING, "`${finding.rule}: ${titleText(finding.rule, finding.kind)}`", "'Finding'"),
    ("a reference called a principal", PRINCIPAL, "'Principal reference' : 'Principal'", "'Principal' : 'Principal'"),
    ("another principal leaves the focus behind", PRINCIPAL, "this.heading().nativeElement.focus()", "undefined"),
    ("the first principal takes the focus", PRINCIPAL, "let shown = false;", "let shown = true;"),
    ("overview: focus lost on retry", "identity/overview.page.ts", RETRY, "page.retry()"),
    ("identity: focus lost on retry", "identity/identity-detail.page.ts", RETRY, "page.retry()"),
    ("principal: focus lost on retry", PRINCIPAL, RETRY, "page.retry()"),
    ("finding: focus lost on retry", FINDING, RETRY, "page.retry()"),
    ("session: focus lost on retry", "session.page.ts", RETRY, "page.retry()"),
    ("sources: focus lost on retry", SOURCES, RETRY, "page.retry()"),
    ("source: focus lost on retry", SOURCES, DETAIL, DETAIL.replace("heading.focus(); ", "")),
    ("identities: focus lost on retry", "identity/identities.page.ts", "heading.focus(); store", "store"),
    ("principals: focus lost on retry", "identity/principals.page.ts", "heading.focus(); store", "store"),
    ("overview: retry reads nothing", "identity/overview.page.ts", RETRY, "heading.focus()"),
    ("principals: retry reads nothing", "identity/principals.page.ts", "heading.focus(); store.reload()", "heading.focus()"),
    ("evaluation: the answer cannot take the focus", EVALUATION, '<div #results tabindex="-1"', "<div #results"),
    ("evaluation: the answer has no role", EVALUATION, ' role="region" [attr.aria-label]="past()', ' [attr.aria-label]="past()'),
    ("evaluation: the latest answer has the name of any", EVALUATION, "past() ? 'Evaluation' : 'Latest evaluation'\" data", "'Evaluation'\" data"),
    ("pages: focus lost with the button", UI, "      place.focus();\n", ""),
    ("pages: focus lost on the first one", UI, "to <= 1 || to >= this.pages()", "to >= this.pages()"),
    ("pages: focus lost on the last one", UI, "to <= 1 || to >= this.pages()", "to <= 1"),
    ("pages: focus taken from a button that stays", UI, "if (to <= 1 || to >= this.pages())", "if (to > 0)"),
    ("pages: the place cannot take the focus", UI, '<span #place tabindex="-1"', "<span #place"),
    ("pages: the place is a stop of the keyboard", UI, '<span #place tabindex="-1"', '<span #place tabindex="0"'),
    ("principals: the page does not turn", "identity/principals.page.ts", "(turn)=\"setParam('page', '' + $event)\"", ""),
    ("identities: the page does not turn", "identity/identities.page.ts", "(turn)=\"setParam('page', '' + $event)\"", ""),
    ("pages: a way that ends stays open", UI, '[disabled]="page() >= pages()"', '[disabled]="false"'),
    ("pages: a way that began stays open", UI, '[disabled]="page() <= 1"', '[disabled]="false"'),
    # A new reading that fails takes its button away
    ("overview: focus lost with a new reading", "identity/overview.page.ts", "heading.focus(); summary", "summary"),
    ("identities: focus lost with a new reading", "identity/identities.page.ts", '(click)="heading.focus(); store', '(click)="store'),
    ("principals: focus lost with a new reading", "identity/principals.page.ts", '(click)="heading.focus(); store', '(click)="store'),
    ("sources: focus lost with a new reading", SOURCES, "heading.focus(); sources", "sources"),
    ("corrections: focus lost with a new reading", "remediation/corrections.page.ts", '(click)="again()"', '(click)="page.retry()"'),
    ("correction: focus lost with a new reading", "remediation/correction-detail.page.ts", '(click)="again()"', '(click)="page.retry()"'),
    ("the heading of a finding is a stop of the keyboard", FINDING, '<h2 #heading tabindex="-1"', '<h2 #heading tabindex="0"'),
    ("the answer is a stop of the keyboard", EVALUATION, '<div #results tabindex="-1"', '<div #results tabindex="0"'),
]

if __name__ == "__main__":
    sys.exit(runner.main(sys.argv[1:]))
