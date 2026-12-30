"""Deliberate faults in what the correlation of identities reads and how it computes its digests (modules/identity), for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py identity tools/mutation/large_reading_identity.py

The sources are never modified on disk. Every fault must be KILLED.
"""

I, C = "IdentityCorrelation.java", "Canonical.java"
FAST = [f"io.identivyr.identity.{t}" for t in ("EvaluationTest", "ReferenceProvenanceTest", "CanonicalTest")]
SLOW = []

T = "killed"
FAULTS = [
    ('objects: a short page is the end', I, '                    more = !page.isEmpty() && read.size() == page.size();',
     '                    more = page.size() == config.bounds().pageSize() && read.size() == page.size();', T),
    ('objects: only one page', I, '                    more = !page.isEmpty() && read.size() == page.size();',
     '                    more = false;', T),
    ('objects: the next type counts as this one', I, 'page.stream().takeWhile(o -> o.type().equals(type)).toList()',
     'page', T),
    ('objects: what is read is not counted', I, 'budget.objects(read.size());',
     'budget.objects(0);', T),
    ('objects: what is not used counts', I, 'budget.objects(read.size());',
     'budget.objects(page.size());', T),
    ('relationships: an account link is not read', I, 'List.of(HAS_SUBJECT, SUBJECT_SERVICE_ACCOUNT)',
     'List.of(HAS_SUBJECT)', T),
    ('relationships: the binding is not read', I, 'List.of(HAS_SUBJECT, SUBJECT_SERVICE_ACCOUNT)',
     'List.of(SUBJECT_SERVICE_ACCOUNT)', T),
    ('relationships: the next type counts as this one', I, 'page.stream().takeWhile(r -> r.type().equals(type)).toList()',
     'page', T),
    ('version: as before', I, 'identity-correlation/3',
     'identity-correlation/2', T),
    ('digest: the length of a nested value is wrong', C, 'int n = length - start;',
     'int n = length;', T),
    ('digest: a set in the order of the memory', C, 'c.stream().map(Canonical::encode).sorted(Arrays::compare)',
     'c.stream().map(Canonical::encode)', T),
    ('digest: a map in the order of the memory', C, '}).sorted(Arrays::compare).forEach(out::append);',
     '}).forEach(out::append);', T),
    ('digest: the name of a record is left out', C, '                write(r.getClass().getSimpleName(), out);\n',
     '', T),
    ('digest: the rest of the value before', C, '        buffer.length = 0;\n        write(v, buffer);',
     '        write(v, buffer);', T),
]
