"""Deliberate faults in what a question about a cluster reads, and in the inverse question (modules/access), for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py access tools/mutation/large_reading_access.py

The sources are never modified on disk. Every fault must be KILLED.
"""

F, V, R = "KubernetesFacts.java", "InverseEvaluator.java", "ItemTypes.java"
FAST = [f"io.identivyr.access.{t}" for t in ("kubernetes.KubernetesReadsTest", "inverse.InverseEvaluatorTest", "kubernetes.KubernetesRbacEvaluatorTest", "kubernetes.KubernetesGoldenCasesTest")]
SLOW = [f"io.identivyr.access.kubernetes.{t}" for t in ("KubernetesPropertiesTest", "KubernetesPotentialEvaluatorTest", "KubernetesSubjectsTest", "KubernetesAnswersUnchangedTest")]

T = "killed"
FAULTS = [
    ('types: the rules are not loaded', F, 'CLUSTER_ROLE_BINDING, POLICY_RULE, BINDING_SUBJECT)',
     'CLUSTER_ROLE_BINDING, BINDING_SUBJECT)', T),
    ('types: the links to the rules are not loaded', F, 'Set.of(HAS_RULE, HAS_SUBJECT));',
     'Set.of(HAS_SUBJECT));', T),
    ('types: one missing type is enough', R, 'objects.containsAll(needed.objects) && relationships',
     'objects.containsAll(needed.objects) || relationships', T),
    ('reader: how often a rule occurs is lost', F, 'facts(o)).map(r -> sameRule.computeIfAbsent(r, x -> x)), null, occurrences(o)',
     'facts(o)).map(r -> sameRule.computeIfAbsent(r, x -> x)), null, 1', T),
    ('reader: every rule is the first one', F, 'sameRule.computeIfAbsent(r, x -> x)',
     'sameRule.isEmpty() ? sameRule.computeIfAbsent(r, x -> x) : sameRule.values().iterator().next()', T),
    ('reader: items are joined twice', F, '            if (joined) {',
     '            if (false) {', T),
    ('reader: the findings of the first item are those of all', F, 'codesOf.computeIfAbsent(findings, all',
     'codesOf.computeIfAbsent(List.of(), none -> null) != null ? Set.of() : codesOf.computeIfAbsent(findings.isEmpty() ? findings : List.of(), all', T),
    ('inverse: the denied are not counted', V, '                denied++;\n',
     '', T),
    ('inverse: one more candidate', V, 'MAX_CANDIDATES = 25_000',
     'MAX_CANDIDATES = 25_001', T),
    ('inverse: the reasons of the denied are lost', V, '.distinct().forEach(code -> deniedReasons.merge(code, 1, Integer::sum))',
     '.distinct().limit(0).forEach(code -> deniedReasons.merge(code, 1, Integer::sum))', T),
    ('index: a binding with a group is only about the others', F, 's.name() != null && (s.kind().equals("User") || s.kind().equals("ServiceAccount"))', 's.name() != null', T),
    ('index: a binding whose subjects are not all known is only about those', F, 'if (b.complete() && b.subjects()', 'if (b.subjects()', T),
    ('index: a subject that cannot be read is nobody', F, 'allMatch(s -> s.name() != null && (s.kind()', 'allMatch(s -> s.name() == null || (s.kind()', T),
    ('index: an account is found by its name alone', F, 'ACCOUNT_USER + s.namespace() + ":" + s.name(),\n                            k', 'ACCOUNT_USER + s.name(),\n                            k', T),
    ('index: only the first subject of a binding is found', F, 'for (SubjectItem s : b.subjects()) {\n                    List<Integer> of', 'for (SubjectItem s : b.subjects().subList(0, 1)) {\n                    List<Integer> of', T),
]
