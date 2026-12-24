"""M2-9: deliberate faults in the inverse questions, for mutate.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate.py . tools/mutation/m2_9_inverse.py 3 -o -pl modules/access -am test -DargLine=-Xmx1g -Dsurefire.skipAfterFailureCount=1 \
      -Dtest='InverseEvaluatorTest,*SubjectsTest,RowAccessTest,KubernetesPotentialEvaluatorTest,KubernetesRbacEvaluatorTest,PostgresqlEvaluatorTest'

The first groups are the four that the mandate asks for: a lost candidate, an UNKNOWN left out, a missing notice, a shortened list.
"""
A = 'modules/access/src/main/java/io/identivyr/access/'
E, I, C = A + 'inverse/InverseEvaluator.java', A + 'inverse/InverseAnswer.java', A + 'inverse/Candidate.java'
DS, DF = A + 'directory/DirectorySubjects.java', A + 'directory/DirectoryFacts.java'
KS, KF = A + 'kubernetes/KubernetesSubjects.java', A + 'kubernetes/KubernetesFacts.java'
PS, PF = A + 'postgresql/PostgresqlSubjects.java', A + 'postgresql/PostgresqlFacts.java'
PE, PR, DP = A + 'postgresql/PostgresqlEvaluator.java', A + 'postgresql/PostgresqlRequest.java', A + 'DependencySet.java'
KP = A + 'kubernetes/potential/KubernetesPotentialEvaluator.java'
RE, RS = A + 'postgresql/Reach.java', A + 'postgresql/RowSecurityEvaluator.java'
RL, RP = A + 'postgresql/RowLayer.java', A + 'postgresql/RowPrivilegesEvaluator.java'
W, KE, AE = A + 'Work.java', A + 'kubernetes/KubernetesRbacEvaluator.java', A + 'directory/DirectoryMembershipEvaluator.java'

LOOP = '        for (Candidate c : candidates.values()) {\n'
UNKNOWN = 'lines.getOrDefault(Outcome.UNKNOWN, List.of()),\n'
GAPS = '        Set<Reason> out = new TreeSet<>(catalog.gaps(facts));\n'
REFUSE = '                throw new EvaluationRefusedException(TOO_MANY);\n'
CASE_K8S = '        facts.accounts().forEach(a -> out.add(account(facts, a)));\n'
ENTRY_K8S = '            keys.add(new EntryKey(p, Kind.%s, KubernetesFacts.%s));\n'

M = [(n, f, a, b, 'killed') for n, f, a, b in [
    # A lost candidate.
    ('first-candidate-lost', E, LOOP, '        for (Candidate c : candidates.values().stream().skip(1).toList()) {\n'),
    ('ad-only-objects', DF, '        principals.add(ref);\n', ''),
    ('ad-only-ends-of-memberships', DF, '                principals.add(new EntityRef(this.source, o.type(), o.nativeId()));\n', ''),
    ('ad-other-types-lost', DS, 'facts.principals().stream().map(', 'facts.principals().stream().filter(p -> DirectoryMembershipEvaluator.answersFor(p)).map('),
    ('k8s-accounts-lost', KS, CASE_K8S, ''),
    ('k8s-accounts-of-unknown-state-lost', KF, '                        namedAccounts.add(account);\n                        if (Evidence.of(o).usable()) {\n',
     '                        if (Evidence.of(o).usable()) {\n                            namedAccounts.add(account);\n'),
    ('k8s-groups-lost', KS, 'facts.subjects().filter(s -> s.name() != null', 'facts.subjects().filter(s -> !"Group".equals(s.kind()) && s.name() != null'),
    ('k8s-named-accounts-lost', KS, 'facts.subjects().filter(s -> s.name() != null', 'facts.subjects().filter(s -> !"ServiceAccount".equals(s.kind()) && s.name() != null'),
    ('k8s-users-lost', KS, 'facts.subjects().filter(s -> s.name() != null', 'facts.subjects().filter(s -> !"User".equals(s.kind()) && s.name() != null'),
    ('pg-public-lost', PS, 'new ArrayList<>(List.of(Candidate.of(PostgresqlRequest.everybody(facts.source()), provenance)))', 'new ArrayList<>()'),
    ('pg-only-observed-roles', PF, '.forEach(r -> roles.add(r.to().nativeId()));', '.forEach(r -> roles.size());'),
    ('pg-only-referred-roles', PF, '.forEach(o -> roles.add(o.nativeId()));', '.forEach(o -> roles.size());'),
    # An UNKNOWN left out, or not told from a denial.
    ('unknown-omitted', E, UNKNOWN, 'List.of(),\n'),
    ('potential-omitted', E, 'lines.getOrDefault(Outcome.POTENTIAL, List.of())', 'List.of()'),
    ('denied-not-counted', E, 'lines.getOrDefault(Outcome.DENIED, List.of()).size()', '0'),
    ('reasons-of-denials-lost', E, '            if (r.outcome() == Outcome.DENIED) {\n', '            if (r.outcome() == null) {\n'),
    ('reason-counted-twice', E, '.map(Reason::code).distinct()', '.map(Reason::code)'),
    ('not-evaluable-is-asked', E, '        return c.notEvaluable().isPresent()\n', '        return c.notEvaluable().isPresent() && facts == null\n'),
    # A missing notice.
    ('no-notice', E, 'Set<Reason> notEnumerable = notEnumerable(action, resource, facts, work);', 'Set<Reason> notEnumerable = new TreeSet<>();'),
    ('gaps-not-in-the-notice', E, GAPS, '        Set<Reason> out = new TreeSet<>();\n'),
    ('unlisted-not-asked', E, 'for (Candidate c : catalog.unlisted(facts)) {', 'for (Candidate c : List.<Candidate>of()) {'),
    ('unlisted-with-the-access-not-reported', E, '                out.add(new Reason("access-of-unlisted-subjects"', '                new TreeSet<Reason>().add(new Reason("access-of-unlisted-subjects"'),
    ('invented-name-shown', E, 'x.detail().replace(c.asked().nativeId(), UNLISTED)', 'x.detail()'),
    ('ad-gap-of-users-missing', DS, 'List.of(DirectoryFacts.USER, DirectoryFacts.COMPUTER, DirectoryFacts.GROUP).forEach', 'List.of(DirectoryFacts.COMPUTER, DirectoryFacts.GROUP).forEach'),
    ('ad-gap-of-computers-missing', DS, 'List.of(DirectoryFacts.USER, DirectoryFacts.COMPUTER, DirectoryFacts.GROUP).forEach', 'List.of(DirectoryFacts.USER, DirectoryFacts.GROUP).forEach'),
    ('ad-unlisted-is-a-known-one', DS, '        while (facts.knows(ID.formatted(n))) {', '        while (facts.knows(ID.formatted(n)) && n < 0) {'),
    ('k8s-gap-of-accounts-missing', KS, ENTRY_K8S.replace('            ', '                ', 1) % ('OBJECT', 'SERVICE_ACCOUNT'), ''),
    ('k8s-gap-of-subjects-missing', KS, ENTRY_K8S % ('RELATIONSHIP', 'HAS_SUBJECT'), ''),
    ('k8s-unreadable-not-reported', KS, '        out.addAll(facts.unreadableSubjects());\n', ''),
    ('k8s-unreadable-account-not-reported', KF, '                        unreadableSubjects.add(new Reason("subject-not-readable", o.type() + "/" + o.nativeId()));\n', ''),
    ('k8s-short-binding-not-reported', KF, '            unreadableSubjects.add(new Reason("subjects-incomplete", o.type() + "/" + o.nativeId()));\n', ''),
    ('pg-gap-missing', PS, '                PostgresqlFacts.ROLE)))), facts.entries()).omissions();', '                PostgresqlFacts.ROLE)))), facts.entries()).qualifying();'),
    # A shortened list, or a bound that is not where it should be.
    ('truncated', E, REFUSE, '                break;\n'),
    ('bound-off-by-one', E, 'if (candidates.size() > maxCandidates) {', 'if (candidates.size() >= maxCandidates) {'),
    ('bound-too-high', E, 'if (candidates.size() > maxCandidates) {', 'if (candidates.size() > maxCandidates + 1) {'),
    ('default-bound', E, 'MAX_CANDIDATES = 1_000;', 'MAX_CANDIDATES = 1_001;'),
    ('refused-candidate-skipped', E, '                notEvaluated.add(c.subject());\n                notEnumerable.add(Reason.of(WORK_LIMIT));\n                continue;\n            }\n',
     '                notEvaluated.add(c.subject());\n                notEnumerable.add(Reason.of(WORK_LIMIT));\n                continue;\n            } catch (EvaluationRefusedException e) {\n                continue;\n            }\n'),
    # Order, one line for a subject, and what a line says.
    ('order-of-arrival', I, '.sorted(Comparator.comparing(Line::subject, ORDER))', '.sorted(Comparator.comparing((Line l) -> l.subject().nativeId()).reversed())'),
    ('wrong-group-accepted', I, 'l.result().outcome() != outcome || ', ''),
    ('other-question-accepted', I, '\n                || !l.result().query().resource().equals(resource)', ''),
    ('two-lines-accepted', I, '        if (distinct != confirmed.size() + potential.size() + unknown.size() + notEvaluated.size()) {', '        if (distinct < 0) {'),
    ('notes-of-the-second-lost', C, '        all.addAll(other.notes);\n', ''),
    ('two-questions-merged', C, '!asked.equals(other.asked) || ', ''),
    # Kubernetes: who a group is asked for as.
    ('k8s-missing-account-not-marked', KS, 'Candidate.of(ref, provenance(Optional.empty()), Reason.of(NOT_OBSERVED))', 'Candidate.of(ref, provenance(Optional.empty()))'),
    ('k8s-anonymous-group-as-a-user', KS, 'ref(KubernetesRequest.USER, "system:anonymous")', 'ref(KubernetesRequest.USER, member)'),
    ('k8s-account-groups-as-declared', KS, '        if (name.equals(ACCOUNTS) || name.startsWith(ACCOUNTS + ":")) {', '        if (name.isEmpty()) {'),
    ('k8s-group-without-itself', KS, 'provenance(Optional.of(Set.of(name))));', 'provenance(Optional.of(Set.of())));'),
    ('k8s-group-of-unknown-groups', KS, 'provenance(Optional.of(Set.of(name))));', 'provenance(Optional.empty()));'),
    ('k8s-member-name-is-somebodys', KS, 'for (int i = 1; taken(name, named); i++) {', 'for (int i = 1; i < 0; i++) {'),
    ('k8s-member-account-is-somebodys', KS, ' || n.startsWith("system:") && n.endsWith(":" + name)', ''),
    # PostgreSQL: PUBLIC as a subject.
    ('pg-public-is-a-role', PE, 'boolean everybody = who.type().equals(PostgresqlRequest.PUBLIC_TYPE);', 'boolean everybody = false;'),
    ('pg-public-member-of-roles', PE, 'request.target() != Target.ROLE ? privilege(null, object) : open.isEmpty() ? noPath(Set.of(Reason.of(INDIRECT))) : undecided();',
     'request.target() != Target.ROLE ? privilege(null, object) : undecided();'),
    ('pg-public-version-ignored', PE, '                if (version.isEmpty()) {\n                    open("server-version-not-determined", "");\n                }\n                // The', '                // The'),
    ('pg-public-doubt-ignored', PE, 'boolean possible = certain || w.holder() == null || reach != null', 'boolean possible = certain || reach != null && w.holder() == null || reach != null'),
    ('pg-public-by-any-spelling', PR, '!subject.nativeId().equals(PUBLIC)', 'subject.nativeId().isEmpty()'),
    ('ad-old-connector-lists-everybody', DS, '        keys.stream().filter(facts::superseded).forEach(', '        keys.stream().filter(k -> false).forEach('),
    # Found in review: a list that is not current, and entries and states that no test had looked at.
    ('old-list-of-subjects-is-complete', DP, '                e.qualifying(out);\n            }\n        }\n        return', '            }\n        }\n        return'),
    ('old-list-hides-behind-a-gap', DP, '            if (own.isEmpty()) {\n', '            if (own.isEmpty() && out.isEmpty()) {\n'),
    ('pg-old-roles-are-complete', PS, '.omissions()', '.blocking()'),
    ('ad-old-accounts-are-complete', DS, '.omissions()', '.blocking()'),
    ('unlisted-denied-on-old-evidence', E, '                out.addAll(d.coverage().qualifying());\n', ''),
    ('unlisted-only-first-reason', E, 'r.reasons().forEach(x -> out.add(', 'r.reasons().stream().limit(1).forEach(x -> out.add('),
    ('other-action-accepted', I, ' || !l.result().query().action().equals(action)', ''),
    ('k8s-gap-of-subject-objects-missing', KS, ENTRY_K8S % ('OBJECT', 'BINDING_SUBJECT'), ''),
    ('k8s-gap-of-the-cluster-missing', KS, 'new TreeSet<>(Set.of(KubernetesFacts.CLUSTER));', 'new TreeSet<>();'),
    ('k8s-gap-of-the-configuration-missing', KS, '        source.configuredBoundary().forEach(e -> partitions.add(e.partition()));\n', ''),
    ('k8s-account-of-unknown-state-exists', KS, 'filter(a -> !facts.observed(a))', 'filter(a -> !facts.accounts().contains(a))'),
    ('ad-gap-of-groups-missing', DS, 'List.of(DirectoryFacts.USER, DirectoryFacts.COMPUTER, DirectoryFacts.GROUP).forEach', 'List.of(DirectoryFacts.USER, DirectoryFacts.COMPUTER).forEach'),
    ('pg-roles-of-unknown-state-lost', PF, 'present(o.applicability()) && o.type().equals(ROLE)', 'o.applicability() == Applicability.CONTEMPORARY && o.type().equals(ROLE)'),
    ('pg-references-of-unknown-state-lost', PF, 'present(r.applicability()) && r.to().type().equals(ROLE)', 'r.applicability() == Applicability.CONTEMPORARY && r.to().type().equals(ROLE)'),
    ('pg-absent-roles-listed', PF, 'present(o.applicability()) && o.type().equals(ROLE)', 'o.type().equals(ROLE)'),
    # The limit on the total work.
    ('spent-work-counts-as-denied', E, '                notEvaluated.add(c.subject());\n', '                lines.computeIfAbsent(Outcome.DENIED, k -> new ArrayList<>()).add(null);\n'),
    ('spent-work-drops-silently', E, '                notEvaluated.add(c.subject());\n', ''),
    ('spent-work-without-a-notice', E, '                notEnumerable.add(Reason.of(WORK_LIMIT));\n', '                notEnumerable.add(Reason.of("other"));\n'),
    ('spent-work-on-the-unlisted-is-silent', E, '                out.add(Reason.of(WORK_LIMIT));\n', ''),
    ('spent-work-stops-the-rest', E, '                notEnumerable.add(Reason.of(WORK_LIMIT));\n                continue;', '                notEnumerable.add(Reason.of(WORK_LIMIT));\n                break;'),
    ('work-not-passed-on', E, 'evaluator.evaluate(query, facts, c.provenance(), work)', 'evaluator.evaluate(query, facts, c.provenance())'),
    ('no-work-accepted', E, 'if (maxCandidates < 1 || maxWork < 1) {', 'if (maxCandidates < 1) {'),
    ('one-step-more', W, 'if (left < count) {', 'if (left < count - 1) {'),
    ('spent-work-comes-back', W, '            left = 0;\n', ''),
    ('answer-that-hides-whom-it-left-out', I, 'if (!notEvaluated.isEmpty() && notEnumerable.isEmpty()) {', 'if (false) {'),
    ('left-out-and-answered', I, '.map(Line::subject), notEvaluated.stream())', '.map(Line::subject), notEvaluated.stream().map(x -> new EntityRef(x.source(), x.type(), x.nativeId() + " ")))'),
    ('left-out-not-in-the-total', I, 'unknown.size() + denied + notEvaluated.size();', 'unknown.size() + denied;'),
    ('k8s-steps-are-free', KE, '            work.step();\n            if (++steps', '            if (++steps'),
    ('ad-steps-are-free', AE, '                    work.step();\n', ''),
    ('pg-steps-are-free', PE, '            work.step();\n', ''),
    ('k8s-derivation-is-free', KE, '                    work.steps(WITNESS);\n', ''),
    ('pg-grant-is-free', PE, '                work.steps(GRANT);\n', ''),
    # What takes time without being a step of its own.
    ('k8s-reason-is-free', KE, '            work.steps(REASON);\n', ''),
    ('k8s-role-is-free', KE, '                work.step();\n', ''),
    ('k8s-long-rule-is-free', KE, '                work.steps(rule.size(request));\n', ''),
    ('k8s-rule-read-at-every-binding', KE, '                covered.put(rule, known);\n', ''),
    ('k8s-evaluation-is-free', KE, '            work.steps(EVALUATION);\n', ''),
    ('k8s-coverage-is-free', KE, '            work.steps(facts.entries().size() / 2); // The coverage is looked for among all entries of the source.\n', ''),
    ('k8s-known-role-does-not-contradict', KE, 'usable > (role.item().usable() ? 1 : 0);', 'usable > 1;'),
    ('k8s-role-contradicts-itself', KE, 'usable > (role.item().usable() ? 1 : 0);', 'usable > 0;'),
    ('pg-derivation-is-free', RE, '                work.steps(DERIVATION);\n', ''),
    ('pg-path-is-free', PE, '            work.steps(path.length);\n', ''),
    ('pg-every-path-is-written', PE, 'if (before > 0 || before == 0 && h.length() + own > best.witness().steps().size()) {', 'if (false) {'),
    ('pg-equal-paths-not-compared', PE, 'h.length() + own > best.witness().steps().size()) {', 'h.length() + own >= best.witness().steps().size()) {'),
    ('pg-shortest-though-in-doubt', PE, 'Comparator.comparingLong(Held::uncertain).thenComparingInt(Held::length)', 'Comparator.comparingInt(Held::length)'),
    ('pg-policy-is-free', RS, '            q.work.steps(REASON + p.roles().size());\n', ''),
    ('k8s-potential-accounts-are-free', KP, '            work.steps(accounts.users().size());\n', ''),
    ('k8s-potential-step-is-free', KP, '                work.steps(STEP);\n', ''),
    # The limit in the evaluator of potential access (M2-10): what the subject has, what it may do, what an account has.
    ('k8s-potential-direct-is-free', KP, 'direct.evaluate(query, facts, ofSubject, work)', 'direct.evaluate(query, facts, ofSubject)'),
    ('k8s-potential-ability-is-free', KP, 'askedFor(source, subject), facts, ofSubject, work)', 'askedFor(source, subject), facts, ofSubject)'),
    ('k8s-potential-account-is-free', KP, 'direct.evaluate(asked, facts, ofAccount, work)', 'direct.evaluate(asked, facts, ofAccount)'),
    # The limit in the three evaluators of a question about rows (M2-7).
    ('pg-row-steps-are-free', RL, '            work.step();\n', ''),
    ('pg-connect-is-free', RP, 'privileges.evaluate(q.connect().askedFor(facts.source(), role), facts, own, work)', 'privileges.evaluate(q.connect().askedFor(facts.source(), role), facts, own)'),
    ('pg-usage-is-free', RP, 'askedFor(facts.source(), role), facts, own, work)\n                :', 'askedFor(facts.source(), role), facts, own)\n                :'),
    ('pg-privilege-is-free', RP, 'privileges.evaluate(q.privilege().askedFor(facts.source(), role), facts, own, work)', 'privileges.evaluate(q.privilege().askedFor(facts.source(), role), facts, own)'),
]]
