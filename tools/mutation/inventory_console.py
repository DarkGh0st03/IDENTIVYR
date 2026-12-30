#!/usr/bin/env python3
"""Deliberate faults in the pages of the credentials and of who answers for the non-human identities (UIR-003, UIR-004), run by the runner of the
access page.

    tools/mutation/inventory_console.py [TEXT ...]    only the faults whose name contains one of the texts
"""
import sys

import m2_12_access_console as runner

runner.ACCESS = runner.ACCESS.replace("access", "inventory")
runner.SPECS = "*.spec.ts"
API, PAGE, WORDS, PARTS, ACCOUNT, PLACE = "credentials-api.ts", "credentials.page.ts", "credentials-text.ts", "credentials-parts.ts", "account-credentials.ts", "list-place.ts"
O_API, O_PAGE, O_WORDS, PRINCIPAL = "owners-api.ts", "owners.page.ts", "owners-text.ts", "../identity/principal-detail.page.ts"
runner.FAULTS = [
    # An answer about credentials that does not hold together
    ("incomplete source that nobody lists", API, "(s.reading === r) === missing", "(s.reading === r) || !missing"),
    ("source that is not covered refused", API, "m.reason === 'source-not-covered' ?", "m.reason === 'zz-not-covered' ?"),
    ("source that is not covered, although one was asked for", API, "everything && !systems.has(m.source)", "!systems.has(m.source)"),
    ("source that is read and not covered", API, "everything && !systems.has(m.source)", "everything"),
    ("source that is not covered without its meaning", WORDS, "  'source-not-covered':", "  'zz-not-covered':"),
    ("date on the wrong side of the list", API, "&& !(word === 'expires' ? apart < 0 : apart > 0)", ""),
    ("year after 9999 refused", API, "/^[+-]?\\d{4,}-", "/^\\d{4,}-"),
    ("year after 9999 not compared", API, "sign + year.padStart(6, '0')", "sign + year"),
    ("end without its date", API, "if (word !== 'expires' && word !== 'expired') {", "if (at === null) {"),
    ("Secret that says more than its name", API, "isSecret(value['secret']) && isUnread(value)", "isSecret(value['secret'])"),
    ("password with a Secret", API, ": value['secret'] === undefined) &&", ": true) &&"),
    ("entry of a source that is not there", API, "systems.get(e.source) === e.system &&", ""),
    ("another object than the one asked about", API, "(subject === null || (entry.subject.kind === subject.type && entry.subject.id === subject.nativeId))", "true"),
    ("values other than the filter", API, "asks(f.persistent, entry.persistent) &&", ""),
    ("expiry other than the filter", API, "asks(f.passwordExpiry, expiryOf(entry.passwordExpiry).word) &&", ""),
    ("source other than the filter", API, "(asked === '' || s.source === asked) &&", ""),
    ("counts that do not agree", API, ": counts.matching === counts.credentials) &&", ": true) &&"),
    ("missing objects not as many as said", API, "counts.matching === missing.objects.reduce((n, o) => n + o.count, 0)", "true"),
    ("no entry and no reason", API, "(whyNone !== null) === (subject !== null && counts.matching === 0)", "true"),
    ("answer without its limits", API, "(value['limits'] as unknown[]).length === 0 ||", ""),
    ("later page of another list", API, "if (place.same !== null &&", "if (false &&"),
    ("page that ends before its end", PLACE, "return next === null ? reached === matching", "return next === null ? true"),
    ("cursor that does not go on", PLACE, "next !== place.cursor &&", ""),
    ("range from one on every page", PLACE, "before: p.before + shown", "before: p.before"),
    ("cursor kept for other filters", PLACE, "source: about, computation: () => FIRST", "source: () => 0, computation: (_, p) => p?.value ?? (about(), FIRST)"),
    ("cursor not sent", API, "cursor === null ? params : params.set('cursor', cursor)", "params"),
    ("filter not sent", API, "params = params.set(name, value);", ""),
    ("address with a value that does not exist", API, "...(known(PERSISTENT, f.persistent) ? [] : ['persistent']),", ""),
    ("values asked of what was not read", API, "f.list === 'missing' && VALUE_FILTERS.some((k) => f[k] !== '')", "false"),
    # What the page of the credentials says
    ("missing sources hidden", PARTS, "@for (m of d.missing.sources; track $index) {", "@for (m of d.missing.sources.slice(0, 0); track $index) {"),
    ("missing objects hidden", PARTS, "@if (d.missing.objects.length > 0) {", "@if (false) {"),
    ("partial list called complete", WORDS, "return d.missing.sources.length > 0 || d.missing.objects.length > 0 || ", "return "),
    ("old source as recent", WORDS, " || s.age !== 'fresh'", ""),
    ("reading in progress unsaid", PARTS, "@if (s.runInProgress) {", "@if (false) {"),
    ("Secret as a password", PARTS, "@if (c.secret) {\n                <td colspan", "@if (false) {\n                <td colspan"),
    ("time of observation missing", PARTS, "<td>{{ c.observedAt }}</td>", "<td></td>"),
    ("not observed as no", WORDS, "'rotation-delegated': 'The account changes it by itself',\n  'not-observed': 'Not observed',", "'rotation-delegated': 'The account changes it by itself',\n  'not-observed': 'Has to change',"),
    ("no expiry set as does not expire", WORDS, "'no-expiry-set': 'No expiry is set',", "'no-expiry-set': 'Does not expire',"),
    ("unknown existence as absence", WORDS, "'Whether it exists is not known'", "'It does not exist'"),
    ("end without the date shown", WORDS, "`${textOf(EXPIRY_TEXT, word)} ${at}`", "textOf(EXPIRY_TEXT, word)"),
    ("note of the core lost", WORDS, "...(note === undefined ? [] : [`The core says: ${visible(note)}`]),", ""),
    ("disabled account as enabled", WORDS, "accountDisabled ? 'The account is disabled'", "!accountDisabled ? 'The account is disabled'"),
    ("words without explanation", PARTS, "@if (words().length > 0) {", "@if (false) {"),
    ("time of the list missing", PAGE, "As of {{ d.evaluatedAt }}. For:", "For:"),
    ("list for other filters than it says", PAGE, "filterOf(filter())", "filterOf(draft())"),
    ("changed filter unsaid", PAGE, "{{ pending() ? '", "{{ false ? '"),
    ("filter applied by itself", PAGE, "    this.draft.update((f) => {", "    queueMicrotask(() => this.apply());\n    this.draft.update((f) => {"),
    ("empty list as no credentials", PAGE, "This does not mean that there are no\n                credentials: what was not read is not counted, and some kinds are never in this list.", ""),
    ("limits of the list hidden", PAGE, "@for (l of d.limits; track $index) {", "@for (l of d.limits.slice(1); track $index) {"),
    ("password changed since unsaid", PAGE, "A password can have been changed since.", ""),
    ("moved list as an error", PAGE, "listingMoved(this.page.error(), this.place.now().cursor)", "listingMoved(null, this.place.now().cursor)"),
    ("refusal without its meaning", PAGE, "conclusion=\"There is no list. This does not mean that there are no credentials.\"", ""),
    ("reads on its own after a refusal", PAGE, "(retry)=\"again()\"", ""),
    ("focus lost with the old entries", PAGE, "      this.results().nativeElement.focus();\n      this.place.following", "      this.place.following"),
    ("contradiction shown as a list", PAGE, "return isCredentialPage(value, this.filter(), this.place.now()) ? value : null;", "return value as CredentialPage | null;"),
    # On the page of an account
    ("account read without asking", ACCOUNT, "computation: () => false,", "computation: () => true,"),
    ("answer kept for another account", ACCOUNT, "source: this.ref,\n    computation: () => false,", "source: this.ref,\n    computation: (_, p) => p?.value ?? false,"),
    ("reason for none unsaid", ACCOUNT, "{{ whyNone(why) }}", ""),
    ("none as no credentials", ACCOUNT, " This does not mean that it has no credentials.</p>", "</p>"),
    ("rest of the entries unsaid", ACCOUNT, "@if (d.next) {", "@if (d.next === '') {"),
    ("coverage of the account hidden", ACCOUNT, "<idv-credential-coverage [page]=\"d\" />", ""),
    # An answer about who answers that does not hold together
    ("present and something else", O_API, "(!says('current') || r.standing.length === 1) &&", ""),
    ("another last evaluation unsaid", O_API, "says('not-of-the-last-evaluation') === (r.evaluation !== latest) &&", ""),
    ("changed sources unsaid", O_API, "says('sources-changed-since') === r.sourcesChangedSince.length > 0 &&", ""),
    ("later attempt unsaid", O_API, "says('later-attempt-not-recorded') === (r.laterAttempt !== null) &&", ""),
    ("violation without its problem", O_API, "(value['outcome'] === 'violation') === (value['problem'] !== null) &&", ""),
    ("exception for a compliant one", O_API, "(value['acceptedUntil'] === null || value['outcome'] === 'violation') &&", ""),
    ("owner and person together", O_API, "!(value['declaredOwner'] !== null && value['declaredPerson'] !== null)", "true"),
    ("name that was not searched", O_API, "(name === '' || i.name.toLowerCase().includes(name.toLowerCase()))", "true"),
    ("outcome other than the filter", O_API, "asks(f.outcome, i.outcome ?? NOT_JUDGED) &&", ""),
    ("number other than the register", O_API, "? matching === counted : matching <= counted", "? true : matching <= counted"),
    ("identity twice", O_API, "unique(shown.map((i) => JSON.stringify([i.source, i.type, i.id]))) &&", ""),
    ("later page of another evaluation", O_API, "(place.same === null || place.same === sameRegister(value as unknown as OwnersPageDocument))", "true"),
    # What the page of the identities says
    ("old register as the present", O_WORDS, "r.standing.length === 1 && r.standing[0] === 'current'", "true"),
    ("unknown standing left out", O_WORDS, "return [...r.standing.filter((s) => !STANDING_ORDER.includes(s)), ...known];", "return known;"),
    ("standing in another order", O_WORDS, "['not-of-the-last-evaluation', 'later-attempt-not-recorded',", "['sources-changed-since', 'not-of-the-last-evaluation', 'later-attempt-not-recorded',"),
    ("nobody declared for a person", O_PAGE, "@else if (i.declaredPerson; as who) {", "@else if (null; as who) {"),
    ("not evaluable as compliant", O_WORDS, "'not-evaluable': 'Not evaluable',", "'not-evaluable': 'Compliant',"),
    ("rule switched off as compliant", O_WORDS, "i.outcome ?? 'not-judged'", "i.outcome ?? 'compliant'"),
    ("accepted as no longer a violation", O_PAGE, " It is still a violation.", ""),
    ("reasons hidden", O_PAGE, "@for (reason of i.reasons; track $index) {", "@for (reason of i.reasons.slice(0, 0); track $index) {"),
    ("number of the evaluation missing", O_PAGE, "Rule G02, in evaluation {{ r.evaluation }}", "Rule G02"),
    ("unread source unsaid", O_PAGE, "@for (s of unread(); track s.source) {", "@for (s of unread().slice(0, 0); track s.source) {"),
    ("undeclared source unsaid", O_PAGE, "@if (r.sourcesNotDeclared.length > 0) {", "@if (false) {"),
    ("declaration without identity unsaid", O_PAGE, "@if (r.declarationsWithoutIdentity.length > 0) {", "@if (r.declarationsWithoutIdentity.length < 0) {"),
    ("never saved as never evaluated", O_PAGE, "@else if (d.evaluation) {", "@else if (d.evaluation && d.evaluation.sequence < 0) {"),
    ("declared as verified", O_PAGE, " Nobody verified it.", ""),
    ("present as true now", O_PAGE, " The core does not know whether the declarations changed since.", ""),
    ("rows as of now", O_PAGE, "<p>Every row is of that moment too: what was recent can be old now, and an exception can have ended.</p>", ""),
    ("name in the address", O_PAGE, "      this.name.set(text);", "      this.name.set(text);\n      void this.router.navigate([], { queryParams: { name: text }, queryParamsHandling: 'merge' });"),
    ("name in the history", O_PAGE, "      this.name.set(text);", "      this.name.set(text);\n      history.replaceState({ ...history.state, text }, '');"),
    ("name kept after the reset", O_PAGE, "    this.name.set('');\n    void", "    void"),
    ("name remembered by the browser", O_PAGE, "type=\"text\" autocomplete=\"off\"", "type=\"text\""),
    ("question about an account without a name", O_PAGE, "return i.name === '' || i.namespace === '' ? null :", "return"),
    ("contradiction shown as identities", O_PAGE, "return isOwnersPage(value, this.filter(), this.name(), this.place.now()) ? value : null;", "return value as OwnersPageDocument | null;"),
    ("credentials offered for a group", PRINCIPAL, "'ad.group'", "'ad.nothing'"),
]

if __name__ == "__main__":
    sys.exit(runner.main(sys.argv[1:]))
